import { ChangeEvent, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import { downloadCsv } from "../fileDownload";
import DeviceImportModal from "../components/DeviceImportModal";
import { useMaintenanceActive, windowFor } from "../maintenanceActive";
import StartupDiffModal from "../components/StartupDiffModal";
import TagInput from "../components/TagInput";
import TagBulkBar from "../components/TagBulkBar";
import TagManagerModal from "../components/TagManagerModal";
import { usePlatforms } from "../platforms";
import type { CredentialProfile } from "./CredentialProfilesPage";
import HelpLink from "../components/HelpLink";

import DeviceCard, { type CollectActive, type CollectLast, type Device } from "../components/DeviceCard";
import {
  allocateRender, BULK_LIMIT_MESSAGE, buildSections, filterDevices, MAX_BULK_DEVICES, mergeStatus, outsideConfirmMessage, PAGE_SIZE, selectedOutside, UNGROUPED,
} from "../devicesView";
import { useModalA11y } from "../useModal";

// ---- 収集の状態（GET /devices/collect-status）
interface CollectStatus { active: Record<string, CollectActive>; last: Record<string, CollectLast>; available: boolean; }

const COLLECT_POLL_FAST = 2500; // 収集が動いている間・依頼した直後の更新間隔（ミリ秒）
const COLLECT_POLL_IDLE = 15000; // 何も動いていないとき（スケジュールや他の人が始めた収集に気づくため）
const COLLECT_BOOST = 30000; // 依頼してから worker が取りかかるまでの間も、短い間隔で確認する時間


interface JumpHostOption { id: string; name: string; hostname: string; }

interface DeviceGroup {
  id: string;
  name: string;
  description: string | null;
  color: string | null;
  device_count: number;
}

const EMPTY_FORM = {
  name: "", hostname: "", platform: "cisco_ios", port: 22,
  username: "", password: "", enable_secret: "", description: "", is_active: true,
  clear_enable_secret: false, jump_host_id: "", group_id: "",
  private_key: "", key_passphrase: "", clear_password: false, clear_private_key: false,
  read_timeout: "", // 空欄 = 既定値
  location: "", owner: "", tags: [] as string[],
  auth_mode: "own" as "own" | "profile", // profile: 認証情報プロファイルを使う / own: この機器だけの認証情報
  credential_profile_id: "",
};

function DeviceModal({
  device, jumpHosts, groups, profiles, defaultGroupId, onClose, onSave,
}: {
  device: Device | null; jumpHosts: JumpHostOption[]; groups: DeviceGroup[]; profiles: CredentialProfile[];
  defaultGroupId?: string; onClose: () => void; onSave: () => void;
}) {
  const isEdit = device !== null;
  const [form, setForm] = useState(() =>
    device
      ? {
          ...EMPTY_FORM,
          name: device.name, hostname: device.hostname, platform: device.platform, port: device.port,
          username: device.username ?? "", description: device.description ?? "", is_active: device.is_active,
          auth_mode: device.credential_profile_id ? "profile" : "own",
          credential_profile_id: device.credential_profile_id ?? "",
          jump_host_id: device.jump_host_id ?? "",
          group_id: device.group_id ?? "",
          location: device.location ?? "", owner: device.owner ?? "", tags: device.tags ?? [],
          read_timeout: device.read_timeout != null ? String(device.read_timeout) : "",
        }
      : { ...EMPTY_FORM, group_id: defaultGroupId ?? "" }
  );
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const dlg = useModalA11y(onClose, saving);
  const [reach, setReach] = useState<{ ok: boolean; message: string } | null>(null);
  const [testing, setTesting] = useState(false);
  const [defaultTimeout, setDefaultTimeout] = useState<number | null>(null);
  const [tagSuggestions, setTagSuggestions] = useState<string[]>([]);
  const [tagPending, setTagPending] = useState(false); // タグの入力欄に、確定できなかった入力が残っている
  useEffect(() => {
    api.get("/devices/defaults").then((r) => setDefaultTimeout(r.data.read_timeout)).catch(() => {});
    // 既存のタグ（入力の候補）。読めなくても入力はできる
    api.get<{ name: string; device_count: number }[]>("/devices/tags")
      .then((r) => setTagSuggestions(r.data.map((t) => t.name))).catch(() => {});
  }, []);
  const set = <K extends keyof typeof form>(k: K, v: (typeof form)[K]) => setForm((f) => ({ ...f, [k]: v }));

  const handleSubmit = async () => {
    if (tagPending) {
      // 長すぎる・使えない文字があるなどで確定できなかった入力が残っている（黙って捨てずに、直すか消してもらう）
      setError("タグの入力が確定できていません。入力欄の内容を直すか、消してから保存してください。");
      return;
    }
    setSaving(true);
    setError("");
    const common = {
      name: form.name,
      hostname: form.hostname,
      platform: form.platform,
      port: form.port,
      description: form.description || null,
      is_active: form.is_active,
      jump_host_id: form.jump_host_id || null,
      group_id: form.group_id || null,
      location: form.location.trim() || null,
      owner: form.owner.trim() || null,
      tags: form.tags,
      read_timeout: form.read_timeout.trim() ? Number(form.read_timeout) : null,
    };
    // プロファイルを使う機器には、機器側の認証情報を送らない（サーバーでも保存しない）
    const body = useProfile ? { ...common, credential_profile_id: form.credential_profile_id } : {
      ...common,
      credential_profile_id: null,
      username: form.username,
      // 編集時、空欄のパスワードは「変更しない」
      password: form.password || undefined,
      private_key: form.private_key || undefined,
      key_passphrase: form.key_passphrase || undefined,
      enable_secret: form.enable_secret || undefined,
      ...(ownSaved
        ? {
            clear_enable_secret: form.clear_enable_secret,
            clear_password: form.clear_password,
            clear_private_key: form.clear_private_key,
          }
        : {}),
    };
    try {
      if (isEdit) await api.put(`/devices/${device.id}`, body);
      else await api.post("/devices/", body);
      onSave();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  /** 選択した踏み台から、このデバイスのIP:ポートに到達できるか確認する */
  const testReach = async () => {
    setTesting(true);
    setReach(null);
    try {
      const r = await api.post(`/jump-hosts/${form.jump_host_id}/test`, {
        dest_host: form.hostname, dest_port: form.port,
      }, { timeout: 90000 });
      setReach(r.data);
    } catch (e) {
      setReach({ ok: false, message: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  // 秘密鍵ファイルを読み込んでテキスト欄に入れる（ブラウザ内で読むだけで、送信は「保存」時のみ）
  const loadKeyFile = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 16 * 1024) {
      setError("秘密鍵ファイルが大きすぎます（16KBまで）");
      return;
    }
    file.text().then((t) => set("private_key", t));
    e.target.value = "";
  };

  const { groups: platformGroups, byId: platformById } = usePlatforms();
  const platformInfo = platformById[form.platform];

  // プロファイルが 0 件で、この機器もプロファイルを使っていなければ切り替えは出さない（従来どおりの画面）
  const showAuthMode = profiles.length > 0 || form.auth_mode === "profile";
  const useProfile = form.auth_mode === "profile";
  const selectedProfile = profiles.find((p) => p.id === form.credential_profile_id);
  // この機器が使っているプロファイルを自分が使用できない場合は、接続先を変えられない
  // （接続先を書き換えると、次の接続でプロファイルのパスワードがそこへ送られるため。サーバー側でも断る）
  const currentProfile = isEdit ? profiles.find((p) => p.id === device.credential_profile_id) : undefined;
  const lockTarget = !!currentProfile && !currentProfile.can_use && useProfile
    && form.credential_profile_id === device?.credential_profile_id;
  // 保存済みの「この機器だけの認証情報」があるか（プロファイルを使っていた機器は機器側に何も持っていない）
  const ownSaved = isEdit && !device.credential_profile_id;
  const leavingProfile = isEdit && !!device.credential_profile_id && !useProfile;
  const willHavePassword = (ownSaved && device.has_password && !form.clear_password) || !!form.password;
  const willHaveKey = (ownSaved && device.has_private_key && !form.clear_private_key) || !!form.private_key;
  const timeoutValid = !form.read_timeout.trim() || (/^\d+$/.test(form.read_timeout.trim())
    && Number(form.read_timeout) >= 10 && Number(form.read_timeout) <= 600);
  const authValid = useProfile ? !!form.credential_profile_id : !!form.username && (willHavePassword || willHaveKey);
  const canSave = form.name && form.hostname && authValid && timeoutValid;

  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">{isEdit ? "デバイス編集" : "デバイス追加"}</p>
        {lockTarget && (
          <p className="form-hint platform-note" style={{ margin: "0 0 12px" }}>
            ⓘ この機器は認証情報プロファイル「{currentProfile.name}」を使っています。あなたはこのプロファイルを使用できないため、
            接続先（IP アドレス・ポート・踏み台）は変更できません。変更するときは、プロファイルの所有者
            {currentProfile.owner_name ? `（${currentProfile.owner_name}）` : ""}に使用の許可を依頼してください。
          </p>
        )}
        <div className="form-group">
          <label className="form-label" htmlFor="dev-name">ホスト名（識別名）</label>
          <input id="dev-name" value={form.name} onChange={(e) => set("name", e.target.value)} />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-group">グループ</label>
          <select id="dev-group" value={form.group_id} onChange={(e) => set("group_id", e.target.value)}>
            <option value="">（未分類）</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-location">設置場所（任意）</label>
          <input id="dev-location" value={form.location} maxLength={200} placeholder="例: 本社 3F サーバー室 ラック A-12"
            onChange={(e) => set("location", e.target.value)} />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-owner">担当（任意）</label>
          <input id="dev-owner" value={form.owner} maxLength={100} placeholder="例: ネットワーク担当（部署・チーム名。個人名は避けてください）"
            onChange={(e) => set("owner", e.target.value)} />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-tags">タグ（任意）</label>
          <TagInput id="dev-tags" value={form.tags} onChange={(t) => set("tags", t)} suggestions={tagSuggestions}
            onPendingChange={setTagPending} />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-host">IPアドレス / FQDN</label>
          <input id="dev-host" value={form.hostname} onChange={(e) => set("hostname", e.target.value)} disabled={lockTarget} />
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 10 }}>
          <div className="form-group">
            <label className="form-label" htmlFor="dev-platform">プラットフォーム</label>
            <select id="dev-platform" value={form.platform} onChange={(e) => set("platform", e.target.value)}>
              {!platformInfo && <option value={form.platform}>{form.platform}</option>}
              {platformGroups.map(([vendor, list]) => (
                <optgroup key={vendor} label={vendor}>
                  {list.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
                </optgroup>
              ))}
            </select>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="dev-port">SSHポート</label>
            <input type="number" id="dev-port" min={1} max={65535} value={form.port} onChange={(e) => set("port", +e.target.value)}
              disabled={lockTarget} />
          </div>
        </div>
        {platformInfo?.note && <p className="form-hint platform-note">ⓘ {platformInfo.note}</p>}
        <div className="form-group">
          <label className="form-label" htmlFor="dev-route">接続経路</label>
          <div style={{ display: "flex", gap: 8 }}>
            <select id="dev-route" value={form.jump_host_id} disabled={lockTarget}
              onChange={(e) => { set("jump_host_id", e.target.value); setReach(null); }}>
              <option value="">直接接続</option>
              {jumpHosts.map((j) => <option key={j.id} value={j.id}>踏み台経由: {j.name}（{j.hostname}）</option>)}
            </select>
            {form.jump_host_id && (
              <button className="btn" style={{ whiteSpace: "nowrap" }} onClick={testReach} disabled={testing || !form.hostname}>
                {testing ? "確認中..." : "到達確認"}
              </button>
            )}
          </div>
          {reach && (
            <p style={{ fontSize: 11, marginTop: 6, color: reach.ok ? "var(--color-success)" : "var(--color-danger)" }}>
              {reach.ok ? "✓ " : "✗ "}{reach.message}
            </p>
          )}
        </div>
        {showAuthMode && (
          <div className="form-group">
            <span className="form-label">認証情報</span>
            <div className="seg-tabs" role="tablist" aria-label="認証情報">
              <button type="button" role="tab" aria-selected={useProfile} className={`seg-tab${useProfile ? " active" : ""}`}
                onClick={() => set("auth_mode", "profile")}>プロファイルを使う</button>
              <button type="button" role="tab" aria-selected={!useProfile} className={`seg-tab${!useProfile ? " active" : ""}`}
                onClick={() => set("auth_mode", "own")}>この機器だけの認証情報を入力する</button>
            </div>
          </div>
        )}
        {useProfile ? (
          <div className="form-group">
            <label className="form-label" htmlFor="dev-profile">認証情報プロファイル</label>
            <select id="dev-profile" value={form.credential_profile_id}
              onChange={(e) => set("credential_profile_id", e.target.value)}>
              <option value="">（選んでください）</option>
              {profiles.map((p) => (
                // 使用できないプロファイルは選べない（この機器がいま使っているものは、そのまま残せる）
                <option key={p.id} value={p.id} disabled={!p.can_use && p.id !== device?.credential_profile_id}>
                  {p.name}（{p.username}）{p.can_use ? "" : " — 使用できません"}
                </option>
              ))}
            </select>
            {profiles.some((p) => !p.can_use) && (
              <p className="cp-hint" style={{ marginTop: 6 }}>
                「使用できません」のプロファイルは、所有者か、使用を許可されたユーザーグループのメンバーだけが割り当てられます。
              </p>
            )}
            {selectedProfile && (
              <p className="form-hint platform-note" style={{ margin: "8px 0 0" }}>
                ユーザー名 {selectedProfile.username} ·{" "}
                {[selectedProfile.has_password && "パスワード", selectedProfile.has_private_key && `秘密鍵（${selectedProfile.key_info ?? ""}）`,
                  selectedProfile.has_enable_secret && "Enable"].filter(Boolean).join("・")}
                <br />
                プロファイルの値で接続します（この機器だけの認証情報は保存しません）。
                {ownSaved && " 保存すると、この機器に入っていた認証情報は消えます。"}
              </p>
            )}
          </div>
        ) : (
          <>
            {leavingProfile && (
              <p className="form-hint platform-note">
                ⓘ プロファイルを外すと、この機器のユーザー名と、パスワードまたは SSH 秘密鍵の入力が必要です。
              </p>
            )}
          <div className="form-group">
            <label className="form-label" htmlFor="dev-user">ユーザー名</label>
            <input id="dev-user" value={form.username} onChange={(e) => set("username", e.target.value)} autoComplete="off" />
          </div>
          <p className="section-label" style={{ marginTop: 6 }}>認証（パスワード・SSH秘密鍵のどちらか、または両方）</p>
          <div className="form-group">
            <label className="form-label" htmlFor="dev-pw">
              パスワード{ownSaved && device.has_password ? "（設定済み。変更時のみ入力）" : ""}
            </label>
            <input type="password" id="dev-pw" autoComplete="new-password" value={form.password}
              onChange={(e) => set("password", e.target.value)} disabled={form.clear_password} />
            {ownSaved && device.has_password && (
              <label className="form-check" style={{ marginTop: 6 }}>
                <input type="checkbox" checked={form.clear_password} onChange={(e) => set("clear_password", e.target.checked)} />
                パスワードを削除する（鍵認証のみにする）
              </label>
            )}
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="dev-key">
              SSH秘密鍵（OpenSSH / PEM 形式）{ownSaved && device.has_private_key ? `— 設定済み: ${device.key_info ?? ""}` : "（任意）"}
            </label>
            <textarea
              id="dev-key"
              className="mono"
              rows={4}
              value={form.private_key}
              onChange={(e) => set("private_key", e.target.value)}
              disabled={form.clear_private_key}
              placeholder={ownSaved && device.has_private_key ? "変更する場合のみ貼り付け" : "-----BEGIN OPENSSH PRIVATE KEY-----\n..."}
              spellCheck={false}
              style={{ fontSize: 11, resize: "vertical" }}
            />
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 6 }}>
              <label className="btn" style={{ padding: "2px 10px", fontSize: 11, cursor: "pointer" }}>
                ファイルから読み込む
                <input type="file" onChange={loadKeyFile} style={{ display: "none" }} disabled={form.clear_private_key} />
              </label>
              {ownSaved && device.has_private_key && (
                <label className="form-check">
                  <input type="checkbox" checked={form.clear_private_key}
                    onChange={(e) => set("clear_private_key", e.target.checked)} />
                  秘密鍵を削除する
                </label>
              )}
            </div>
          </div>
          {(form.private_key || (ownSaved && device.has_private_key && !form.clear_private_key)) && (
            <div className="form-group">
              <label className="form-label" htmlFor="dev-passphrase">鍵のパスフレーズ（鍵が保護されている場合）</label>
              <input type="password" id="dev-passphrase" autoComplete="new-password" value={form.key_passphrase}
                onChange={(e) => set("key_passphrase", e.target.value)} />
            </div>
          )}
          {!(willHavePassword || willHaveKey) && (
            <p className="form-error">パスワードとSSH秘密鍵の少なくとも一方が必要です</p>
          )}
          <div className="form-group">
            <label className="form-label" htmlFor="dev-enable">
              Enableシークレット（任意{ownSaved && device.has_enable_secret ? "・設定済み。変更時のみ入力" : ""}）
            </label>
            <input type="password" id="dev-enable" autoComplete="new-password" value={form.enable_secret}
              onChange={(e) => set("enable_secret", e.target.value)} disabled={form.clear_enable_secret} />
            {ownSaved && device.has_enable_secret && (
              <label className="form-check" style={{ marginTop: 6 }}>
                <input type="checkbox" checked={form.clear_enable_secret}
                  onChange={(e) => set("clear_enable_secret", e.target.checked)} />
                Enableシークレットを削除する
              </label>
            )}
          </div>
          </>
        )}
        <div className="form-group">
          <label className="form-label" htmlFor="dev-timeout">応答待ち時間（秒・任意）</label>
          <input type="number" id="dev-timeout" min={10} max={600} value={form.read_timeout}
            placeholder={`空欄で既定値${defaultTimeout ? `（${defaultTimeout}秒）` : ""}`}
            onChange={(e) => set("read_timeout", e.target.value)} />
          <p style={{ fontSize: 11, marginTop: 4, color: timeoutValid ? "var(--color-muted)" : "var(--color-danger)" }}>
            {timeoutValid
              ? "ログイン後のプロンプトやコマンド結果を待つ上限（10〜600秒）。応答の遅い機器でタイムアウトする場合に延ばしてください"
              : "10〜600 の整数で入力してください"}
          </p>
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="dev-desc">説明（任意）</label>
          <input id="dev-desc" value={form.description} onChange={(e) => set("description", e.target.value)} />
        </div>
        <label className="form-check" style={{ marginBottom: 14 }}>
          <input type="checkbox" checked={form.is_active} onChange={(e) => set("is_active", e.target.checked)} />
          有効（一括収集・スケジュール収集の対象にする）
        </label>
        {error && <p className="form-error">{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={saving}>キャンセル</button>
          <button className="btn btn-primary" onClick={handleSubmit} disabled={saving || !canSave}>
            {isEdit ? "保存" : "追加"}
          </button>
        </div>
      </div>
    </div>
  );
}

// ============================================================ グループ管理

const GROUP_COLORS = ["#4f8ef7", "#34d399", "#fbbf24", "#fb923c", "#f87171", "#c084fc", "#5eead4", "#7c82a3"];

function GroupManagerModal({
  groups, onClose, onChanged,
}: { groups: DeviceGroup[]; onClose: () => void; onChanged: () => void }) {
  const [editing, setEditing] = useState<{ id: string | null; name: string; description: string; color: string | null } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);

  const save = async () => {
    if (!editing) return;
    setBusy(true);
    setError("");
    const body = { name: editing.name.trim(), description: editing.description.trim() || null, color: editing.color };
    try {
      if (editing.id) await api.put(`/device-groups/${editing.id}`, body);
      else await api.post("/device-groups/", body);
      setEditing(null);
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  /** 1つ上・下へ動かす（並び順はすべての画面のグループの表示に使う） */
  const move = async (index: number, delta: number) => {
    const ids = groups.map((g) => g.id);
    const j = index + delta;
    if (j < 0 || j >= ids.length) return;
    [ids[index], ids[j]] = [ids[j], ids[index]];
    setBusy(true);
    setError("");
    try {
      await api.put("/device-groups/order", { ids });
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (g: DeviceGroup) => {
    const msg = g.device_count
      ? `グループ「${g.name}」を削除しますか？\n所属している${g.device_count}台は「未分類」に戻ります（機器は削除されません）。`
      : `グループ「${g.name}」を削除しますか？`;
    if (!window.confirm(msg)) return;
    try {
      await api.delete(`/device-groups/${g.id}`);
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal grp-modal" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">グループの管理</p>
        {groups.length === 0 && !editing && (
          <p className="topo-muted" style={{ marginBottom: 12 }}>グループはまだありません。拠点や用途ごとに作ると、機器をまとめて表示できます。</p>
        )}
        {groups.length > 1 && !editing && (
          <p className="topo-muted topo-small" style={{ marginBottom: 8 }}>▲▼ で並び順を変えられます（デバイス管理・各画面のグループの選択肢などに共通）</p>
        )}
        <ul className="grp-list">
          {groups.map((g, i) => (
            <li key={g.id} className="grp-row">
              <span className="grp-move">
                <button className="btn btn-sm" disabled={busy || i === 0} onClick={() => move(i, -1)}
                  title="上へ" aria-label={`${g.name} を上へ`}>▲</button>
                <button className="btn btn-sm" disabled={busy || i === groups.length - 1} onClick={() => move(i, 1)}
                  title="下へ" aria-label={`${g.name} を下へ`}>▼</button>
              </span>
              <span className="grp-dot" style={{ background: g.color ?? "#7c82a3" }} />
              <div className="grp-row-body">
                <div className="grp-row-name">{g.name}<span className="topo-muted topo-small">　{g.device_count}台</span></div>
                {g.description && <div className="topo-muted topo-small">{g.description}</div>}
              </div>
              <button className="btn" onClick={() => setEditing({ id: g.id, name: g.name, description: g.description ?? "", color: g.color })}>編集</button>
              <button className="btn btn-danger" onClick={() => remove(g)}>削除</button>
            </li>
          ))}
        </ul>
        {editing ? (
          <div className="grp-edit">
            <p className="section-label">{editing.id ? "グループを編集" : "新しいグループ"}</p>
            <div className="form-group">
              <label className="form-label" htmlFor="grp-name">名前</label>
              <input id="grp-name" value={editing.name} maxLength={128} autoFocus placeholder="例: 本社 / 大阪拠点 / DC"
                onChange={(e) => setEditing({ ...editing, name: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="grp-desc">説明（任意）</label>
              <input id="grp-desc" value={editing.description} maxLength={1000}
                onChange={(e) => setEditing({ ...editing, description: e.target.value })} />
            </div>
            <div className="form-group">
              <span className="form-label">色</span>
              <div className="topo-swatches" role="radiogroup" aria-label="色">
                {GROUP_COLORS.map((c) => (
                  <button key={c} type="button" role="radio" aria-checked={editing.color === c} aria-label={c}
                    className={`topo-swatch${editing.color === c ? " active" : ""}`} style={{ background: c }}
                    onClick={() => setEditing({ ...editing, color: c })} />
                ))}
              </div>
            </div>
            <div className="btn-row" style={{ marginTop: 8 }}>
              <button className="btn" onClick={() => setEditing(null)}>やめる</button>
              <button className="btn btn-primary" onClick={save} disabled={busy || !editing.name.trim()}>保存</button>
            </div>
          </div>
        ) : (
          <button className="btn" onClick={() => setEditing({ id: null, name: "", description: "", color: GROUP_COLORS[groups.length % GROUP_COLORS.length] })}>
            ＋ グループを追加
          </button>
        )}
        {error && <p className="form-error" style={{ marginTop: 10 }}>{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>閉じる</button>
        </div>
      </div>
    </div>
  );
}

// ============================================================ 一覧

function readPref<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(key);
    return v === null ? fallback : (JSON.parse(v) as T);
  } catch {
    return fallback;
  }
}
function writePref(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* 保存できなくても動作に影響なし */
  }
}

/** 中身が同じ間は同じオブジェクトを返す（再取得のたびに新しい配列になる値を、memo の部品に渡すため） */
function useStable<T>(value: T): T {
  const key = JSON.stringify(value);
  return useMemo(() => JSON.parse(key) as T, [key]);
}

export default function DevicesPage() {
  const navigate = useNavigate();
  const { can } = useAuth();
  const maintenance = useStable(useMaintenanceActive()); // 1 分ごとの読み直しで中身が同じなら、カードに渡す値を変えない
  const { label: platformLabel } = usePlatforms();
  const canWrite = can(PERM.DEVICE_WRITE);
  const canTerminal = can(PERM.TERMINAL);
  const canConfigRead = can(PERM.CONFIG_READ);
  const [startupFor, setStartupFor] = useState<Device | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [modal, setModal] = useState<{ device: Device | null; groupId?: string } | null>(null);
  const [managing, setManaging] = useState(false);
  const [managingTags, setManagingTags] = useState(false);
  const [importing, setImporting] = useState(false);
  const [collecting, setCollecting] = useState(false);
  const [message, setMessage] = useState("");
  const [jumpHosts, setJumpHosts] = useState<JumpHostOption[]>([]);
  const [profiles, setProfiles] = useState<CredentialProfile[]>([]);
  const [error, setError] = useState("");
  // 表示の設定はブラウザに覚えておく
  const [view, setView] = useState<"group" | "list">(() => readPref("devices:view", "group"));
  const [groupFilter, setGroupFilter] = useState<string>(() => readPref("devices:group", ""));
  const [collapsed, setCollapsed] = useState<string[]>(() => readPref("devices:collapsed", []));
  const [query, setQuery] = useState("");
  const [tagFilter, setTagFilter] = useState<string[]>([]); // 選んだタグ（すべてを持つ機器だけ＝AND）
  const [selecting, setSelecting] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [groupsFailed, setGroupsFailed] = useState(false); // グループの一覧を取得できなかった（機器は表示する）
  const [groupsLoaded, setGroupsLoaded] = useState(false); // グループの一覧を一度でも取得できた
  const [moveTo, setMoveTo] = useState("");

  useEffect(() => writePref("devices:view", view), [view]);
  useEffect(() => writePref("devices:group", groupFilter), [groupFilter]);
  useEffect(() => writePref("devices:collapsed", collapsed), [collapsed]);

  const load = useCallback(() => {
    api.get<Device[]>("/devices/").then((r) => setDevices(r.data)).catch((e) => setError(errorMessage(e)));
    api.get<DeviceGroup[]>("/device-groups/").then((r) => { setGroups(r.data); setGroupsLoaded(true); setGroupsFailed(false); })
      .catch(() => setGroupsFailed(true)); // 機器の一覧とは別に読む（グループの失敗で機器まで消さない）
  }, []);
  useEffect(() => {
    load();
    api.get<JumpHostOption[]>("/jump-hosts/").then((r) => setJumpHosts(r.data)).catch(() => undefined);
  }, [load]);

  // ---- 収集の状態を定期的に読む。動いている間と依頼した直後は短い間隔、それ以外は長い間隔
  const [collectStatus, setCollectStatus] = useState<CollectStatus | null>(null);
  const boostUntil = useRef(0);
  const watched = useRef<Set<string>>(new Set()); // 今回の収集で動いていた機器（終わったときの集計用）
  const pollNow = useRef<() => void>(() => undefined);
  useEffect(() => {
    let stopped = false;
    let timer: number | undefined;
    const tick = async () => {
      window.clearTimeout(timer);
      let busy = false;
      try {
        const { data } = await api.get<CollectStatus>("/devices/collect-status");
        if (stopped) return;
        setCollectStatus((prev) => mergeStatus(prev, data)); // 変わっていない機器の分は同じ値のままにする（カードを描き直さない）
        const ids = Object.keys(data.active);
        busy = ids.length > 0;
        ids.forEach((id) => watched.current.add(id));
        if (!busy && watched.current.size > 0) {
          // 動いていた収集がすべて終わった: 結果をまとめて知らせ、一覧（機器台帳の項目など）を読み直す
          const done = [...watched.current];
          watched.current = new Set();
          boostUntil.current = 0;
          const failed = done.filter((id) => data.last[id]?.status === "failed").length;
          setMessage(failed
            ? `収集が終わりました（成功 ${done.length - failed} 台・失敗 ${failed} 台）。失敗した機器はカードの「✗ 収集失敗」にカーソルを合わせると理由が出ます。`
            : `収集が終わりました（${done.length} 台すべて成功）。`);
          load();
        }
      } catch {
        /* 一時的に読めなくても、次の回でやり直す */
      }
      if (stopped) return;
      timer = window.setTimeout(tick, busy || Date.now() < boostUntil.current ? COLLECT_POLL_FAST : COLLECT_POLL_IDLE);
    };
    pollNow.current = () => { void tick(); };
    void tick();
    // 別のタブから戻ってきたときはすぐ読み直す
    const onVisible = () => { if (document.visibilityState === "visible") void tick(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load]);
  /** 収集を依頼した直後に呼ぶ: しばらく短い間隔で状態を確認する */
  const watchCollect = () => {
    boostUntil.current = Date.now() + COLLECT_BOOST;
    pollNow.current();
  };
  const activeCounts = useMemo(() => {
    const c = { running: 0, waiting: 0 };
    Object.values(collectStatus?.active ?? {}).forEach((a) => { if (a.state === "running") c.running += 1; else c.waiting += 1; });
    return c;
  }, [collectStatus]);
  // 認証情報プロファイルは編集画面を開くときに読み直す（別の画面で追加した直後でも選べるように）
  useEffect(() => {
    if (modal) api.get<CredentialProfile[]>("/credential-profiles/").then((r) => setProfiles(r.data)).catch(() => undefined);
  }, [modal]);

  // 絞り込みで指定していたグループが削除されたら解除する
  useEffect(() => {
    // 一覧を取得できているときだけ判断する（取得に失敗しているときは解除しない。最後の 1 件を削除して 0 件になった場合も解除する）
    if (groupFilter && groupFilter !== UNGROUPED && groupsLoaded && !groupsFailed && !groups.some((g) => g.id === groupFilter)) {
      setGroupFilter("");
    }
  }, [groups, groupFilter, groupsLoaded, groupsFailed]);

  // 削除された機器の ID は選択から外す（残すと「絞り込みの外」と数えられ、一括操作が 404 になる）
  useEffect(() => {
    setSelected((s) => {
      if (!s.size) return s;
      const alive = new Set(devices.map((d) => d.id));
      const next = [...s].filter((id) => alive.has(id));
      return next.length === s.size ? s : new Set(next);
    });
  }, [devices]);

  const collectAll = async () => {
    setCollecting(true);
    setError("");
    try {
      await api.post("/devices/collect/all");
      setMessage("全機器の収集を依頼しました。進み具合は各機器のカードに表示します。");
      watchCollect();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setTimeout(() => setCollecting(false), 3000);
    }
  };

  const collectGroup = async (groupId: string, name: string) => {
    setError("");
    try {
      await api.post(`/device-groups/${groupId}/collect`);
      setMessage(`グループ「${name}」の機器の収集を依頼しました。進み具合は各機器のカードに表示します。`);
      watchCollect();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const deleteDevice = useCallback(async (d: Device) => {
    if (!confirm(`「${d.name}」を削除しますか？`)) return;
    try {
      await api.delete(`/devices/${d.id}`);
      load();
    } catch (err) {
      setError(errorMessage(err));
    }
  }, [load]);

  const toggle = useCallback((id: string) =>
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id); else n.add(id);
      return n;
    }), []);
  const openTerminal = useCallback((id: string) => navigate(`/terminal/${id}`), [navigate]);
  const editDevice = useCallback((d: Device) => setModal({ device: d }), []);

  // 機器の ID → タグ（一括の付け外しで、選んだ機器のタグを引く。1 台ずつ全体を探さない）
  const tagsById = useMemo(() => new Map(devices.map((d) => [d.id, d.tags])), [devices]);
  const tagsOf = useCallback((id: string) => tagsById.get(id) ?? [], [tagsById]);

  const moveSelected = async () => {
    if (!selected.size || selected.size > MAX_BULK_DEVICES) return;
    if (outsideIds.length > 0 && !confirm(outsideConfirmMessage(outsideIds.length))) return;
    setError("");
    try {
      const target = moveTo === UNGROUPED ? null : moveTo;
      await api.post("/device-groups/assign", { device_ids: [...selected], group_id: target });
      const name = target ? groups.find((g) => g.id === target)?.name : "未分類";
      setMessage(`${selected.size}台を「${name}」へ移動しました。`);
      setSelected(new Set());
      setSelecting(false);
      setMoveTo("");
      load();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  // 機器に付いているタグと、その機器数（絞り込みの選択肢）
  const tagCounts = useMemo(() => {
    const m = new Map<string, number>();
    devices.forEach((d) => d.tags.forEach((t) => m.set(t, (m.get(t) ?? 0) + 1)));
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0], "ja"));
  }, [devices]);
  // 絞り込みで選んでいたタグが、どの機器にも無くなったら解除する
  useEffect(() => {
    if (devices.length && tagFilter.some((t) => !tagCounts.some(([n]) => n === t))) {
      setTagFilter((f) => f.filter((t) => tagCounts.some(([n]) => n === t)));
    }
  }, [tagCounts, tagFilter, devices.length]);
  const addTagFilter = useCallback((t: string) => setTagFilter((f) => (f.includes(t) ? f : [...f, t])), []);

  const colorOf = useMemo(() => new Map(groups.map((g) => [g.id, g.color])), [groups]);
  // 検索の入力欄は遅らせず、全体の絞り込みだけを後回しにする（打つたびに全台を絞り込み直して固まらないように）
  const deferredQuery = useDeferredValue(query);
  // グループの一覧を取得できていないときは、グループでの絞り込みを使わない（保存してあった絞り込みで機器が 0 台にならないように）
  const effectiveGroupFilter = groupsFailed && groupFilter !== UNGROUPED ? "" : groupFilter;
  const narrowed = !!deferredQuery.trim() || tagFilter.length > 0;
  const visible = useMemo(
    () => filterDevices(devices, { groupFilter: effectiveGroupFilter, tagFilter, query: deferredQuery }),
    [devices, effectiveGroupFilter, tagFilter, deferredQuery],
  );
  const ungroupedCount = useMemo(() => devices.filter((d) => !d.group_id).length, [devices]);

  // グループ別の表示: グループ → 未分類 の順。絞り込み中は該当するものだけ（1 回なでて振り分ける）
  const sections = useMemo(
    () => buildSections(groups, visible, effectiveGroupFilter, narrowed, groupsFailed),
    [groups, visible, effectiveGroupFilter, narrowed, groupsFailed],
  );

  // 選択のうち、いまの絞り込みの外にある機器（見えないまま実行してしまわないよう、件数を出して外せるようにする）
  const outsideIds = useMemo(() => selectedOutside(selected, visible), [selected, visible]);
  const selectedIds = useMemo(() => [...selected], [selected]); // TagBulkBar に渡す配列は、選択が変わらない間は同じものにする
  const overLimit = selected.size > MAX_BULK_DEVICES;

  // ---- 段階表示: 描くカードを先頭から PAGE_SIZE 台までにし、下までスクロールしたら続きを足す。
  // 絞り込み・選択・一括操作は visible（絞り込みの結果の全体）が対象で、描く台数には左右されない
  const resetKey = `${view}|${effectiveGroupFilter}|${tagFilter.join("\n")}|${deferredQuery.trim().toLowerCase()}`;
  const [renderLimit, setRenderLimit] = useState({ key: resetKey, limit: PAGE_SIZE });
  const limit = renderLimit.key === resetKey ? renderLimit.limit : PAGE_SIZE; // 絞り込みの条件が変わったら先頭に戻す
  const plan = useMemo(
    () => (view === "list"
      ? { counts: {} as Record<string, number>, total: visible.length, rendered: Math.min(visible.length, limit), shownSections: 0 }
      : allocateRender(sections, collapsed, limit)),
    [view, visible.length, sections, collapsed, limit],
  );
  const hasMore = plan.rendered < plan.total;
  const showMore = useCallback(() => setRenderLimit({ key: resetKey, limit: limit + PAGE_SIZE }), [resetKey, limit]);
  const canObserve = typeof IntersectionObserver !== "undefined";
  const sentinel = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    const el = sentinel.current;
    if (!hasMore || !el || !canObserve) return;
    // 続きを足した後も番兵が見えていれば、すぐ次の回が呼ばれる（画面が埋まるまで足す）
    const io = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) showMore(); }, {
      // 実際にスクロールしているのは .page-body（overflow: auto）。余白の 400px はその枠に対して効かせる
      root: el.closest(".page-body"), rootMargin: "400px",
    });
    io.observe(el);
    return () => io.disconnect();
  }, [hasMore, canObserve, showMore]);

  const onShowStartup = canConfigRead ? setStartupFor : undefined;
  const card = (d: Device, showGroup: boolean) => (
    <DeviceCard
      key={d.id} d={d} canWrite={canWrite} canTerminal={canTerminal} selecting={selecting}
      selected={selected.has(d.id)} showGroup={showGroup} groupColor={d.group_id ? colorOf.get(d.group_id) ?? null : null}
      collectActive={collectStatus?.active[d.id]} collectLast={collectStatus?.last[d.id]}
      maintenance={windowFor(maintenance, d.id)} platformLabel={platformLabel}
      onToggle={toggle} onOpen={openTerminal} onEdit={editDevice} onDelete={deleteDevice}
      onShowStartup={onShowStartup} onTagClick={addTagFilter}
    />
  );

  return (
    <div className="page">
      {startupFor && <StartupDiffModal deviceId={startupFor.id} deviceName={startupFor.name} onClose={() => setStartupFor(null)} />}
      {modal && (
        <DeviceModal device={modal.device} jumpHosts={jumpHosts} groups={groups} profiles={profiles} defaultGroupId={modal.groupId}
          onClose={() => setModal(null)} onSave={load} />
      )}
      {managingTags && <TagManagerModal onClose={() => setManagingTags(false)} onChanged={load} />}
      {managing && <GroupManagerModal groups={groups} onClose={() => setManaging(false)} onChanged={load} />}
      {importing && (
        <DeviceImportModal onClose={() => setImporting(false)}
          onDone={(n, u) => { load(); setError(""); setMessage(`CSV から ${n > 0 || u === 0 ? `${n} 台を登録${u > 0 ? `・${u} 台を更新` : ""}` : `${u} 台を更新`}しました。取り込んだ CSV ファイルは削除してください。`); }} />
      )}
      <div className="page-header">
        <span className="page-title">デバイス管理<HelpLink topic="devices" /></span>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn" title="機器の一覧（モデル・シリアル番号・OS バージョンを含む）を CSV で出力します"
            onClick={() => downloadCsv("/devices/export", {}, "devices.csv").catch((e) => setError(errorMessage(e)))}>
            台帳 CSV
          </button>
          {canWrite && (
            <button className="btn" title="CSV ファイルから複数の機器をまとめて登録します" onClick={() => setImporting(true)}>
              CSV 取り込み
            </button>
          )}
          {canWrite && <button className="btn" onClick={() => setManaging(true)}>グループの管理</button>}
          {canWrite && <button className="btn" onClick={() => setManagingTags(true)}>タグの管理</button>}
          {canWrite && (
            <button className="btn" onClick={() => setModal({ device: null, groupId: groupFilter && groupFilter !== UNGROUPED ? groupFilter : undefined })}>
              ＋ 追加
            </button>
          )}
          {can(PERM.COLLECT) && (
            <button className="btn btn-primary" onClick={collectAll} disabled={collecting}>
              {collecting ? "投入中..." : "↻ 一括収集"}
            </button>
          )}
        </div>
      </div>

      <div className="page-body">
        {error && <p className="form-error">{error}</p>}
        {groupsFailed && (
          <p className="form-error" role="status" data-testid="groups-failed">
            グループの一覧を取得できませんでした。機器は表示していますが、グループ別の表示は「未分類」にまとめています。{" "}
            <button className="link-btn" onClick={load}>再取得</button>
          </p>
        )}
        {message && <p style={{ fontSize: 12, color: "var(--color-success)", marginBottom: 12 }}>{message}</p>}

        <div className="dev-toolbar">
          <div className="seg-tabs" role="tablist" aria-label="表示方法">
            <button role="tab" aria-selected={view === "group"} className={`seg-tab${view === "group" ? " active" : ""}`} onClick={() => setView("group")}>グループ別</button>
            <button role="tab" aria-selected={view === "list"} className={`seg-tab${view === "list" ? " active" : ""}`} onClick={() => setView("list")}>一覧</button>
          </div>
          <select className="dev-filter" value={effectiveGroupFilter} onChange={(e) => setGroupFilter(e.target.value)} aria-label="グループで絞り込み">
            <option value="">すべてのグループ</option>
            {groups.map((g) => <option key={g.id} value={g.id}>{g.name}（{g.device_count}）</option>)}
            <option value={UNGROUPED}>未分類（{ungroupedCount}）</option>
          </select>
          <input className="dev-search" value={query} onChange={(e) => setQuery(e.target.value)}
            placeholder="名前・IP・モデル・S/N・設置場所・担当" aria-label="名前・IP・モデル・S/N・設置場所・担当" />
          {tagCounts.length > 0 && (
            <select className="dev-filter dev-tag-filter" value="" aria-label="タグで絞り込み"
              onChange={(e) => { if (e.target.value) addTagFilter(e.target.value); }}>
              <option value="">タグで絞り込み…</option>
              {tagCounts.filter(([t]) => !tagFilter.includes(t)).map(([t, n]) => <option key={t} value={t}>{t}（{n}）</option>)}
            </select>
          )}
          {tagFilter.length > 0 && (
            <span role="group" className="tag-chips tag-filter-active" aria-label="絞り込み中のタグ">
              {tagFilter.map((t) => (
                <span key={t} className="tag-chip">
                  {t}
                  <button type="button" className="tag-chip-x" aria-label={`タグ「${t}」の絞り込みを外す`}
                    onClick={() => setTagFilter(tagFilter.filter((x) => x !== t))}>×</button>
                </span>
              ))}
              {tagFilter.length > 1 && <span className="topo-muted topo-small">（すべてを持つ機器）</span>}
            </span>
          )}
          <span className="topo-muted topo-small">{visible.length} / {devices.length}台</span>
          {hasMore && (
            <span className="topo-muted topo-small" role="status" data-testid="staged-note">
              {plan.total} 台中 {plan.rendered} 台を表示。{canObserve ? "下へスクロールすると続きを表示" : "続きは下の「さらに表示」を押すと表示"}
              （ブラウザのページ内検索では、表示していない機器は見つかりません）
            </span>
          )}
          {(activeCounts.running > 0 || activeCounts.waiting > 0) && (
            <span className="collect-summary" role="status">
              <span className="collect-spin" aria-hidden="true" />
              収集中 {activeCounts.running} 台{activeCounts.waiting > 0 ? `・待ち ${activeCounts.waiting} 台` : ""}
            </span>
          )}
          {collectStatus && !collectStatus.available && (
            <span className="topo-muted topo-small" title="Redis に接続できないため、収集が動いているかを表示できません">収集の進み具合を取得できません</span>
          )}
          {canWrite && devices.length > 0 && (
            <button className={`btn${selecting ? " btn-primary" : ""}`} style={{ marginLeft: "auto" }}
              onClick={() => { setSelecting(!selecting); setSelected(new Set()); }}>
              {selecting ? "選択をやめる" : "選択してグループ・タグを変更"}
            </button>
          )}
        </div>

        {selecting && (
          <div className="dev-selectbar">
            <span>{selected.size}台を選択中</span>
            {outsideIds.length > 0 && (
              <>
                <span className="form-error" role="status" data-testid="selected-outside">
                  （うち {outsideIds.length} 台はいまの絞り込みの外）
                </span>
                <button className="link-btn" onClick={() => {
                  const out = new Set(outsideIds);
                  setSelected((s) => new Set([...s].filter((id) => !out.has(id))));
                }}>
                  絞り込みの外の選択を外す
                </button>
              </>
            )}
            <button className="link-btn" onClick={() => setSelected(new Set(visible.map((d) => d.id)))}>
              {visible.length > plan.rendered ? `絞り込みの結果をすべて選択（${visible.length}台）` : "表示中をすべて選択"}
            </button>
            <button className="link-btn" onClick={() => setSelected(new Set())}>解除</button>
            {groups.length > 0 && (
              <>
                <select value={moveTo} onChange={(e) => setMoveTo(e.target.value)} aria-label="移動先のグループ" style={{ width: "auto" }}>
                  <option value="">移動先を選択</option>
                  {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  <option value={UNGROUPED}>未分類に戻す</option>
                </select>
                <button className="btn btn-primary" onClick={moveSelected} disabled={!selected.size || !moveTo || overLimit}>移動</button>
              </>
            )}
            <TagBulkBar deviceIds={selectedIds} outsideCount={outsideIds.length} tagsOf={tagsOf} disabledReason={overLimit ? BULK_LIMIT_MESSAGE : undefined}
              onDone={(m) => { setMessage(m); setSelected(new Set()); setSelecting(false); load(); }} />
          </div>
        )}

        {devices.length === 0 ? (
          <p className="topo-muted">デバイスが登録されていません。</p>
        ) : view === "list" ? (
          <div className="device-grid">{(plan.rendered < visible.length ? visible.slice(0, plan.rendered) : visible).map((d) => card(d, true))}</div>
        ) : (
          sections.slice(0, plan.shownSections).map((s) => {
            const isCollapsed = collapsed.includes(s.key);
            return (
              <section key={s.key} className="dev-group">
                <div className="dev-group-bar">
                  <button
                    className="dev-group-head" aria-expanded={!isCollapsed}
                    onClick={() => setCollapsed(isCollapsed ? collapsed.filter((k) => k !== s.key) : [...collapsed, s.key])}
                  >
                    <span className="dev-group-caret">{isCollapsed ? "▸" : "▾"}</span>
                    <span className="grp-dot" style={{ background: s.color ?? "#4a5178" }} />
                    <span className="dev-group-name">{s.name}</span>
                    <span className="topo-muted topo-small">{s.devices.length}台</span>
                    {s.description && <span className="topo-muted topo-small dev-group-desc">— {s.description}</span>}
                  </button>
                  {s.group && can(PERM.COLLECT) && s.devices.some((d) => d.is_active) && (
                    <button className="btn btn-sm" onClick={() => collectGroup(s.key, s.name)} title="このグループの有効な機器をまとめて収集">
                      このグループを収集
                    </button>
                  )}
                </div>
                {!isCollapsed && (
                  s.devices.length ? (
                    plan.counts[s.key] > 0 && (
                      <div className="device-grid">
                        {(plan.counts[s.key] < s.devices.length ? s.devices.slice(0, plan.counts[s.key]) : s.devices).map((d) => card(d, false))}
                      </div>
                    )
                  ) : (
                    <p className="topo-muted topo-small dev-group-empty">
                      このグループには機器がありません。
                      {canWrite && <> 機器の「編集」でグループを選ぶか、「選択してグループへ移動」で追加できます。</>}
                    </p>
                  )
                )}
              </section>
            );
          })
        )}
        {hasMore && (canObserve ? (
          // 番兵: これが見える所までスクロールされたら、続きを描く
          <div ref={sentinel} role="status" className="topo-muted topo-small" style={{ textAlign: "center", padding: 12 }} data-testid="staged-sentinel">
            続きを表示中…（残り {plan.total - plan.rendered} 台）
          </div>
        ) : (
          <div style={{ textAlign: "center", padding: 12 }}>
            <button className="btn" onClick={showMore}>さらに表示（残り {plan.total - plan.rendered} 台）</button>
          </div>
        ))}
      </div>
    </div>
  );
}
