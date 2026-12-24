import { memo } from "react";
import type { ActiveWindow } from "../maintenanceActive";

export interface Device {
  id: string;
  name: string;
  hostname: string;
  platform: string;
  port: number;
  username: string | null; // 接続に使うユーザー名（プロファイルを使う機器はプロファイルのもの）
  description: string | null;
  is_active: boolean;
  // has_* と key_info は接続に実際に使う認証情報（プロファイルを使う機器はプロファイルのもの）
  has_enable_secret: boolean;
  has_password: boolean;
  has_private_key: boolean;
  key_info: string | null;
  jump_host_id: string | null;
  group_id: string | null;
  group_name: string | null;
  location: string | null; // 設置場所
  owner: string | null; // 担当（部署・チームなどの自由な文字）
  tags: string[];
  jump_host_name: string | null;
  credential_profile_id: string | null;
  credential_profile_name: string | null;
  read_timeout: number | null;
  // 機器台帳（収集のときに自動で読み取る。未取得・対象外の機種は null）
  model: string | null;
  serial_number: string | null;
  os_version: string | null;
  reported_hostname: string | null;
  inventory_at: string | null;
  // 保存し忘れの検出（startup と running の不一致）。対象外の機種・無効なら null
  startup_state: "synced" | "unsaved" | "unknown" | null;
  startup_added: number | null;
  startup_removed: number | null;
  startup_checked_at: string | null;
}

// ---- 収集の状態（GET /devices/collect-status）
export interface CollectActive { state: "queued" | "running" | "retry"; seconds: number; triggered_by: string | null; }
export interface CollectLast { status: "success" | "failed"; at: string; message: string | null; }

function fmtCollectAt(iso: string): string {
  const d = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z");
  return d.toLocaleString("ja-JP", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}
function fmtElapsed(sec: number): string {
  return sec < 60 ? `${sec} 秒` : `${Math.floor(sec / 60)} 分 ${sec % 60} 秒`;
}

/** カードに出す収集の状態。動いていれば「待ち・収集中・再試行待ち」、そうでなければ最後の結果 */
function CollectState({ active, last }: { active?: CollectActive; last?: CollectLast }) {
  if (active?.state === "running") {
    return (
      <p className="collect-st collect-running" title="コンフィグを収集しています">
        <span className="collect-spin" aria-hidden="true" />収集中… {fmtElapsed(active.seconds)}
      </p>
    );
  }
  if (active?.state === "queued") {
    return <p className="collect-st collect-queued" title="収集を依頼しました。順番を待っています">⏳ 収集待ち</p>;
  }
  if (active?.state === "retry") {
    return (
      <p className="collect-st collect-queued" title="一時的な失敗のため、少し待ってからやり直します">
        ↻ 再試行待ち{last?.status === "failed" && last.message ? `（${last.message.slice(0, 40)}）` : ""}
      </p>
    );
  }
  if (!last) return <p className="collect-st collect-none">未収集</p>;
  if (last.status === "failed") {
    return (
      <p className="collect-st collect-failed" title={last.message ?? "収集に失敗しました"}>
        ✗ 収集失敗 {fmtCollectAt(last.at)}
      </p>
    );
  }
  return <p className="collect-st collect-ok" title="最後の収集は成功しました">✓ 収集 {fmtCollectAt(last.at)}</p>;
}

/** 台帳の項目をカーソルを合わせたときに表示する文章 */
function inventoryTitle(d: Device): string {
  const at = d.inventory_at ? new Date(d.inventory_at.endsWith("Z") ? d.inventory_at : d.inventory_at + "Z").toLocaleString("ja-JP") : "";
  return [
    d.model && `モデル: ${d.model}`, d.os_version && `OS バージョン: ${d.os_version}`,
    d.serial_number && `シリアル番号: ${d.serial_number}`, d.reported_hostname && `機器側のホスト名: ${d.reported_hostname}`,
    at && `取得: ${at}`,
  ].filter(Boolean).join("\n");
}

/** 保存し忘れを最後に比べた日時（読み取れなかった回は更新しないため、古いことがある） */
function startupChecked(d: Device): string {
  if (!d.startup_checked_at) return "";
  const iso = d.startup_checked_at;
  return `最後に比べた日時: ${new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").toLocaleString("ja-JP")}。`;
}

/**
 * 機器のカード 1 枚。memo にしてあるので、props が変わらないカードは描き直さない
 * （親は props を安定させて渡すこと: コールバックは useCallback、選択は Set でなく boolean）
 */
function DeviceCardInner({
  d, canWrite, canTerminal, selecting, selected, showGroup, groupColor, collectActive, collectLast, maintenance, platformLabel,
  onToggle, onOpen, onEdit, onDelete, onShowStartup, onTagClick,
}: {
  onTagClick: (tag: string) => void; // タグのチップを押したとき、そのタグで絞り込む
  collectActive?: CollectActive; collectLast?: CollectLast;
  maintenance?: ActiveWindow; // この機器の通知を止めている、実施中のメンテナンス時間帯
  d: Device; canWrite: boolean; canTerminal: boolean; selecting: boolean; selected: boolean; showGroup: boolean;
  groupColor: string | null; platformLabel: (id: string) => string;
  // 以下は機器を引数に取る（カードごとにクロージャを作らず、親が 1 つのコールバックを共有できるように）
  onToggle: (id: string) => void; onOpen: (id: string) => void;
  onEdit: (d: Device) => void; onDelete: (d: Device) => void;
  onShowStartup?: (d: Device) => void; // 差分を開く（コンフィグを閲覧できる人だけ）
}) {
  return (
    <div
      className={`device-card${selected ? " selected" : ""}`}
      style={canTerminal || selecting ? undefined : { cursor: "default" }}
      onClick={() => (selecting ? onToggle(d.id) : canTerminal && onOpen(d.id))}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 6 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          {selecting && (
            <input type="checkbox" className="device-check" checked={selected} aria-label={`${d.name} を選択`}
              onClick={(e) => e.stopPropagation()} onChange={() => onToggle(d.id)} />
          )}
          <span className={`badge ${d.is_active ? "badge-success" : "badge-neutral"}`}>
            {d.is_active ? "● Active" : "Inactive"}
          </span>
          {d.startup_state === "unsaved" && (
            onShowStartup ? (
              <button type="button" className="badge badge-warning startup-badge" onClick={(e) => { e.stopPropagation(); onShowStartup(d); }}
                title={`running-config に startup-config へ保存されていない変更があります（+${d.startup_added ?? 0} / -${d.startup_removed ?? 0} 行）。${startupChecked(d)}クリックで差分を表示`}>
                未保存
              </button>
            ) : (
              <span className="badge badge-warning"
                title={`running-config に startup-config へ保存されていない変更があります（+${d.startup_added ?? 0} / -${d.startup_removed ?? 0} 行）。${startupChecked(d)}`}>未保存</span>
            )
          )}
          {maintenance && (
            <span className="badge badge-warning" data-testid="maintenance-badge"
              title={`メンテナンス時間帯「${maintenance.name}」の間は、この機器の通知（変更・収集の失敗・違反・Ping監視など）を止めています`}>
              メンテナンス中
            </span>
          )}
        </div>
        {canWrite && !selecting && (
          <div style={{ display: "flex", gap: 4 }}>
            <button className="btn" style={{ padding: "2px 8px", fontSize: 11 }} onClick={(e) => { e.stopPropagation(); onEdit(d); }}>編集</button>
            <button className="btn btn-danger" style={{ padding: "2px 8px", fontSize: 11 }} onClick={(e) => { e.stopPropagation(); onDelete(d); }}>削除</button>
          </div>
        )}
      </div>
      <p className="device-card-name">{d.name}</p>
      <p className="device-card-info">{d.hostname}</p>
      <p className="device-card-info" style={{ marginTop: 2 }}>
        {platformLabel(d.platform)} · port {d.port}
      </p>
      {(d.model || d.os_version || d.serial_number) && (
        <p className="device-card-info device-card-inv" style={{ marginTop: 2 }} title={inventoryTitle(d)}>
          {[d.model, d.os_version].filter(Boolean).join(" · ") || d.serial_number}
          {d.serial_number && (d.model || d.os_version) && <span className="device-card-serial"> S/N {d.serial_number}</span>}
        </p>
      )}
      {d.has_private_key && (
        <p className="device-card-info" style={{ marginTop: 2 }}>🔑 鍵認証{d.has_password ? "＋パスワード" : ""}</p>
      )}
      {d.jump_host_name && (
        <p className="device-card-info" style={{ marginTop: 2 }}>↪ 踏み台経由: {d.jump_host_name}</p>
      )}
      {d.credential_profile_name && (
        <p className="device-card-info device-card-profile" style={{ marginTop: 2 }}>🪪 認証: {d.credential_profile_name}</p>
      )}
      {d.location && (
        <p className="device-card-info device-card-attr" style={{ marginTop: 2 }} title={`設置場所: ${d.location}`}>
          📍 {d.location}
        </p>
      )}
      {d.owner && (
        <p className="device-card-info device-card-attr" style={{ marginTop: 2 }} title={`担当: ${d.owner}`}>
          👤 担当: {d.owner}
        </p>
      )}
      {d.tags.length > 0 && (
        <div role="group" className="tag-chips" aria-label="タグ">
          {d.tags.slice(0, 3).map((t) => (
            <button key={t} type="button" className="tag-chip tag-chip-btn" title={`タグ「${t}」で絞り込む`}
              onClick={(e) => { e.stopPropagation(); onTagClick(t); }}>{t}</button>
          ))}
          {d.tags.length > 3 && (
            <span className="tag-chip tag-chip-more" title={d.tags.slice(3).join("、")}>+{d.tags.length - 3}</span>
          )}
        </div>
      )}
      {showGroup && (
        <p className="device-card-info device-card-group" style={{ marginTop: 4 }}>
          <span className="grp-dot" style={{ background: groupColor ?? "#4a5178" }} />
          {d.group_name ?? "未分類"}
        </p>
      )}
      <CollectState active={collectActive} last={collectLast} />
      {canTerminal && !selecting && (
        <p style={{ fontSize: 11, color: "var(--color-accent)", marginTop: 8 }}>クリックでターミナルを開く →</p>
      )}
    </div>
  );
}

export const DeviceCard = memo(DeviceCardInner);
export default DeviceCard;
