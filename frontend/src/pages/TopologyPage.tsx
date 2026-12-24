import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent, type ReactNode } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  Background, BackgroundVariant, ConnectionMode, Controls, MiniMap, ReactFlow, ReactFlowProvider,
  applyEdgeChanges, applyNodeChanges, useReactFlow,
  type Connection, type EdgeChange, type FinalConnectionState, type NodeChange,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { toCanvas } from "html-to-image";
import { api, errorMessage } from "../api/client";
import { PERM, useAuth } from "../auth";
import { usePlatforms } from "../platforms";
import {
  DEFAULT_SIZE, DEVICE_NODE_SIZE, ICON_LABELS, PALETTE, POINT_SIZE, SHAPE_LABELS, STATE_LABELS, VIEW_LABELS,
  defaultIcon, formatTime, forRender, fromFlow, newId, toFlow,
  type AreaNode, type Arrow, type CloudNode, type DeviceIcon, type DeviceNode, type DeviceStatus, type FontSize,
  type LineStyle, type LineWidth, type LinkEdge, type MapDetail, type MapSummary, type PointNode, type Routing,
  type SegmentNode, type ShapeKind, type ShapeNode, type TextNode, type TopoNode, type TopologyData,
  type UnmanagedNode, type ViewKind,
} from "../topology/model";
import { DeviceIconSvg, TopologyContext, nodeTypes } from "../topology/nodes";
import { edgeTypes } from "../topology/LinkEdge";
import HelpLink from "../components/HelpLink";
import { useModalA11y } from "../useModal";

interface DeviceItem { id: string; name: string; hostname: string; platform: string; group_id: string | null; group_name: string | null; }

const STATUS_REFRESH_MS = 30_000;
const HISTORY_LIMIT = 100; // 取り消せる操作の数
type Snapshot = { nodes: TopoNode[]; edges: LinkEdge[] };
const LAST_MAP_KEY = "topology:last-map";

function lastMap(): string | null {
  try {
    return localStorage.getItem(LAST_MAP_KEY);
  } catch {
    return null;
  }
}

// ============================================================ ページ（構成図の一覧・切り替え）

export default function TopologyPage() {
  const { mapId } = useParams();
  const [searchParams] = useSearchParams();
  // 物理構成 / 論理構成（URL の ?view=logical で切り替え。再読み込みしても同じ表示に戻る）
  const view: ViewKind = searchParams.get("view") === "logical" ? "logical" : "physical";
  const viewQuery = view === "logical" ? "?view=logical" : "";
  const navigate = useNavigate();
  const { can } = useAuth();
  const canWrite = can(PERM.TOPOLOGY_WRITE);
  const [maps, setMaps] = useState<MapSummary[] | null>(null);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [error, setError] = useState("");
  const [creating, setCreating] = useState<null | { copyFrom?: MapSummary }>(null);
  const dirtyRef = useRef(false);

  const loadMaps = useCallback(async () => {
    try {
      setMaps((await api.get<MapSummary[]>("/topology/maps")).data);
    } catch (e) {
      setError(errorMessage(e));
    }
  }, []);

  useEffect(() => {
    loadMaps();
    api.get<DeviceItem[]>("/devices/").then((r) => setDevices(r.data)).catch(() => {});
  }, [loadMaps]);

  // 構成図が指定されていなければ、前回開いていた構成図（無ければ先頭）を開く
  useEffect(() => {
    if (maps && maps.length && (!mapId || !maps.some((m) => m.id === mapId))) {
      // 一覧の読み込み中にほかのメニューへ移動していたら何もしない（移動先の画面の読み込み待ちの間はこの画面が
      // 残っており、ここで構成図へ移動すると、押したメニューから構成図へ引き戻されてしまう）
      if (!window.location.pathname.startsWith("/topology")) return;
      const last = lastMap();
      navigate(`/topology/${maps.some((m) => m.id === last) ? last : maps[0].id}${viewQuery}`, { replace: true });
    }
  }, [maps, mapId, navigate, viewQuery]);

  useEffect(() => {
    if (!mapId) return;
    try {
      localStorage.setItem(LAST_MAP_KEY, mapId);
    } catch {
      /* 保存できなくても動作に影響なし */
    }
  }, [mapId]);

  // 未保存の変更がある状態でブラウザを閉じる・再読み込みするときは確認する
  useEffect(() => {
    const h = (e: BeforeUnloadEvent) => {
      if (dirtyRef.current) e.preventDefault();
    };
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, []);

  const switchMap = (id: string) => {
    if (id === mapId) return;
    if (dirtyRef.current && !window.confirm("保存していない変更があります。破棄して切り替えますか？")) return;
    dirtyRef.current = false;
    navigate(`/topology/${id}${viewQuery}`);
  };

  const switchView = (v: ViewKind) => {
    if (v === view || !mapId) return;
    if (dirtyRef.current && !window.confirm("保存していない変更があります。破棄して切り替えますか？")) return;
    dirtyRef.current = false;
    navigate(`/topology/${mapId}${v === "logical" ? "?view=logical" : ""}`);
  };

  const current = maps?.find((m) => m.id === mapId) ?? null;

  return (
    <div className="page">
      {creating && (
        <MapFormModal
          title={creating.copyFrom ? "構成図を複製" : "構成図を作成"}
          initial={{
            name: creating.copyFrom ? `${creating.copyFrom.name}（コピー）` : "",
            description: creating.copyFrom?.description ?? "",
          }}
          onClose={() => setCreating(null)}
          onSubmit={async (v) => {
            const r = await api.post<MapDetail>("/topology/maps", { ...v, copy_from: creating.copyFrom?.id ?? null });
            await loadMaps();
            dirtyRef.current = false;
            navigate(`/topology/${r.data.id}${viewQuery}`);
          }}
        />
      )}
      {maps === null ? (
        <div className="page-body">{error ? <p className="form-error">{error}</p> : "読み込み中..."}</div>
      ) : maps.length === 0 ? (
        <>
          <div className="page-header"><span className="page-title">構成図<HelpLink topic="topology" /></span></div>
          <div className="page-body">
            <div className="topo-empty">
              <p>構成図はまだありません。</p>
              {canWrite ? (
                <>
                  <p className="topo-muted">登録済みの機器を配置して線で結び、拠点やフロアごとの簡易構成図を作れます。</p>
                  <button className="btn btn-primary" onClick={() => setCreating({})}>＋ 構成図を作成</button>
                </>
              ) : (
                <p className="topo-muted">構成図の作成はオペレーター以上の権限が必要です。</p>
              )}
            </div>
          </div>
        </>
      ) : current ? (
        <ReactFlowProvider key={`${current.id}:${view}`}>
          <Editor
            mapId={current.id}
            view={view}
            onSwitchView={switchView}
            maps={maps}
            devices={devices}
            canWrite={canWrite}
            onSwitch={switchMap}
            onCreate={() => setCreating({})}
            onDuplicate={() => setCreating({ copyFrom: current })}
            onChanged={loadMaps}
            onDeleted={async () => {
              dirtyRef.current = false;
              await loadMaps();
              navigate("/topology", { replace: true });
            }}
            onDirtyChange={(d) => (dirtyRef.current = d)}
          />
        </ReactFlowProvider>
      ) : null}
    </div>
  );
}

function MapFormModal({
  title, initial, onClose, onSubmit,
}: {
  title: string;
  initial: { name: string; description: string };
  onClose: () => void;
  onSubmit: (v: { name: string; description: string | null }) => Promise<void>;
}) {
  const [name, setName] = useState(initial.name);
  const [description, setDescription] = useState(initial.description);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const dlg = useModalA11y(onClose, busy);
  const submit = async () => {
    setBusy(true);
    setError("");
    try {
      await onSubmit({ name: name.trim(), description: description.trim() || null });
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="modal-overlay">
      <div ref={dlg} className="modal" onClick={(e) => e.stopPropagation()}>
        <p className="modal-title">{title}</p>
        <div className="form-group">
          <label className="form-label" htmlFor="map-name">名前</label>
          <input id="map-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="例: 本社ネットワーク" autoFocus />
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="map-desc">説明（任意）</label>
          <input id="map-desc" value={description} onChange={(e) => setDescription(e.target.value)} />
        </div>
        {error && <p className="form-error">{error}</p>}
        <div className="btn-row">
          <button className="btn" onClick={onClose} disabled={busy}>キャンセル</button>
          <button className="btn btn-primary" onClick={submit} disabled={busy || !name.trim()}>保存</button>
        </div>
      </div>
    </div>
  );
}

// ============================================================ エディタ（1つの構成図）

interface EditorProps {
  mapId: string;
  view: ViewKind;
  onSwitchView: (v: ViewKind) => void;
  maps: MapSummary[];
  devices: DeviceItem[];
  canWrite: boolean;
  onSwitch: (id: string) => void;
  onCreate: () => void;
  onDuplicate: () => void;
  onChanged: () => void;
  onDeleted: () => void;
  onDirtyChange: (dirty: boolean) => void;
}

function Editor(props: EditorProps) {
  const {
    mapId, view, onSwitchView, maps, devices, canWrite, onSwitch, onCreate, onDuplicate, onChanged, onDeleted, onDirtyChange,
  } = props;
  // このエディタで扱うキャンバス（物理構成 / 論理構成）
  const docOf = useCallback((d: MapDetail): TopologyData => (view === "logical" ? d.logical : d.data), [view]);
  const rf = useReactFlow<TopoNode, LinkEdge>();
  const wrapper = useRef<HTMLDivElement>(null);
  const [detail, setDetail] = useState<MapDetail | null>(null);
  const [nodes, setNodes] = useState<TopoNode[]>([]);
  const [edges, setEdges] = useState<LinkEdge[]>([]);
  const [statuses, setStatuses] = useState<Record<string, DeviceStatus>>({});
  const [editing, setEditing] = useState(false);
  const [dirty, setDirtyState] = useState(false);
  const [snap, setSnap] = useState(true);
  const [error, setError] = useState("");
  const [conflict, setConflict] = useState(false);
  const [notice, setNotice] = useState("");
  const [saving, setSaving] = useState(false);
  const [editingMeta, setEditingMeta] = useState(false);
  const [unreadable, setUnreadable] = useState(false); // 保存データを読めず、開けなかった（API の code が topology_unreadable）
  const [deleteError, setDeleteError] = useState("");

  // ---------------------------------------------------------------- 取り消し・やり直し（編集中のみ）
  // 保存しても履歴は残し、保存より前の状態にも戻せる（保存した位置を savedAt に記録し、そこから動くと「未保存」）。
  // 読み込み・破棄・別の構成図への切り替えではリセットする
  // 変更の直前の状態（nodes / edges）を積む。連続した入力（同じ項目へのタイピング）は1回分にまとめる
  const nodesRef = useRef(nodes);
  const edgesRef = useRef(edges);
  nodesRef.current = nodes;
  edgesRef.current = edges;
  const history = useRef<{ past: Snapshot[]; future: Snapshot[]; savedAt: number; sendingAt: number; lastKey: string; lastAt: number; batching: boolean }>(
    { past: [], future: [], savedAt: 0, sendingAt: -1, lastKey: "", lastAt: 0, batching: false }
  );
  const [historyLen, setHistoryLen] = useState({ past: 0, future: 0 });
  const syncHistory = () => setHistoryLen({ past: history.current.past.length, future: history.current.future.length });
  const resetHistory = useCallback(() => {
    history.current = { past: [], future: [], savedAt: 0, sendingAt: -1, lastKey: "", lastAt: 0, batching: false };
    setHistoryLen({ past: 0, future: 0 });
  }, []);
  /** 変更の直前に呼ぶ。key を渡すと、同じ key が続く間（1.5 秒以内）は1回分にまとめる */
  const checkpoint = useCallback((key = "") => {
    const h = history.current;
    const now = Date.now();
    if (h.batching) return; // 同じ操作から続けて届く変更（ノードと線の削除など）
    if (key && key === h.lastKey && now - h.lastAt < 1500) {
      h.lastAt = now;
      return;
    }
    if (h.past.length < h.savedAt) h.savedAt = -1; // 保存した状態には戻れなくなった
    if (h.past.length < h.sendingAt) h.sendingAt = -1;
    h.past.push({ nodes: nodesRef.current, edges: edgesRef.current });
    if (h.past.length > HISTORY_LIMIT) {
      h.past.shift();
      h.savedAt -= 1;
      h.sendingAt -= 1;
    }
    h.future = [];
    h.lastKey = key;
    h.lastAt = now;
    h.batching = true;
    window.setTimeout(() => { h.batching = false; }, 0);
    setHistoryLen({ past: h.past.length, future: 0 });
  }, []);

  // 親から渡される関数は描画のたびに作り直されるため、ref 経由で呼ぶ（読み込みが繰り返されないように）
  const onDirtyRef = useRef(onDirtyChange);
  onDirtyRef.current = onDirtyChange;
  const setDirty = useCallback((d: boolean) => {
    setDirtyState(d);
    onDirtyRef.current(d);
  }, []);

  // 画面を閉じた（別の構成図へ切り替えた）あとに届いた保存の応答で、親の「未保存」を書き換えない
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  /**
   * saved: 保存の結果を反映するとき（値は、送った内容がいまのキャンバスと違うか）。
   * キャンバスは今の表示のまま、取り消しの履歴も残す
   */
  const applyDetail = useCallback((d: MapDetail, saved?: { changed: boolean }) => {
    setDetail(d);
    setStatuses(d.devices);
    setConflict(false);
    if (saved) {
      const h = history.current;
      // 保存した位置は、送った時点の履歴の位置。その位置に戻れなくなっていたら、変更が無いときだけ今の位置にする
      h.savedAt = h.sendingAt >= 0 ? h.sendingAt : saved.changed ? -1 : h.past.length;
      h.sendingAt = -1;
      h.lastKey = ""; // 応答の前後の入力も別々に取り消す
      setDirty(saved.changed);
      return;
    }
    setDirty(false);
    const flow = toFlow(docOf(d));
    setNodes(flow.nodes);
    setEdges(flow.edges);
    resetHistory();
  }, [setDirty, docOf, resetHistory]);

  const load = useCallback(async () => {
    setError("");
    setUnreadable(false);
    try {
      applyDetail((await api.get<MapDetail>(`/topology/maps/${mapId}`)).data);
    } catch (e) {
      // ほかの 500（DB の一時的な切断など）では削除を案内しない（削除は戻せないため）
      const res = (e as { response?: { data?: { detail?: { code?: string } } } }).response;
      setUnreadable(res?.data?.detail?.code === "topology_unreadable");
      setError(errorMessage(e));
    }
  }, [mapId, applyDetail]);

  useEffect(() => {
    load();
  }, [load]);

  // 収集状態を定期的に更新する（配置は上書きしない）
  const refreshStatus = useCallback(async () => {
    try {
      const r = await api.get<Record<string, DeviceStatus>>(`/topology/maps/${mapId}/status`);
      setStatuses((prev) => ({ ...prev, ...r.data }));
    } catch {
      /* 一時的な失敗は無視 */
    }
  }, [mapId]);
  useEffect(() => {
    const t = window.setInterval(refreshStatus, STATUS_REFRESH_MS);
    return () => window.clearInterval(t);
  }, [refreshStatus]);

  useEffect(() => {
    if (!notice) return;
    const t = window.setTimeout(() => setNotice(""), 4000);
    return () => window.clearTimeout(t);
  }, [notice]);

  // ---------------------------------------------------------------- 変更
  const resizingRef = useRef(false);
  // グループ枠（area）をドラッグしたときに一緒に動かすノード。ドラッグ開始時の枠の中にあるもの
  const carryRef = useRef<{ areaId: string; members: Set<string> } | null>(null);
  const onNodeDragStart = useCallback((e: MouseEvent | TouchEvent, node: TopoNode) => {
    checkpoint();
    // Alt（Option）を押しながらなら枠だけを動かす。複数選択でまとめて動かすときは React Flow に任せる
    if (node.type !== "area" || e.altKey || nodesRef.current.filter((n) => n.selected).length > 1) {
      carryRef.current = null;
      return;
    }
    const w = node.measured?.width ?? node.width ?? 0;
    const h = node.measured?.height ?? node.height ?? 0;
    const inside = (n: TopoNode) => {
      const cx = n.position.x + (n.measured?.width ?? n.width ?? 0) / 2;
      const cy = n.position.y + (n.measured?.height ?? n.height ?? 0) / 2;
      return cx >= node.position.x && cx <= node.position.x + w && cy >= node.position.y && cy <= node.position.y + h;
    };
    const members = new Set(nodesRef.current.filter((n) => n.id !== node.id && inside(n)).map((n) => n.id));
    carryRef.current = members.size ? { areaId: node.id, members } : null;
  }, [checkpoint]);
  const onNodeDragStop = useCallback(() => {
    carryRef.current = null;
  }, []);

  const draggingRef = useRef(false);
  const onNodesChange = useCallback((changes: NodeChange<TopoNode>[]) => {
    // ドラッグの開始は onNodeDragStart、サイズ変更は開始時の1回だけ記録する
    if (changes.some((c) => c.type === "remove")) checkpoint();
    // 矢印キーの移動は dragging: false だけが届く（ドラッグの終わりの false は、開始時に記録済みなので除く）
    if (changes.some((c) => c.type === "position" && c.dragging === true)) {
      draggingRef.current = true;
    } else if (changes.some((c) => c.type === "position" && c.dragging === false)) {
      if (!draggingRef.current) checkpoint("move");
      draggingRef.current = false;
    }
    const resizing = changes.some((c) => c.type === "dimensions" && c.resizing === true);
    if (resizing && !resizingRef.current) checkpoint();
    if (changes.some((c) => c.type === "dimensions" && c.resizing !== undefined)) resizingRef.current = resizing;
    const carry = carryRef.current;
    const areaMove = carry && changes.find((c): c is Extract<NodeChange<TopoNode>, { type: "position" }> =>
      c.type === "position" && c.id === carry.areaId && !!c.position);
    if (carry && areaMove) {
      setNodes((nds) => {
        const before = nds.find((n) => n.id === carry.areaId);
        const next = applyNodeChanges(changes, nds);
        if (!before || !areaMove.position) return next;
        const dx = areaMove.position.x - before.position.x;
        const dy = areaMove.position.y - before.position.y;
        if (!dx && !dy) return next;
        return next.map((n) => (carry.members.has(n.id)
          ? { ...n, position: { x: n.position.x + dx, y: n.position.y + dy } } : n));
      });
    } else {
      setNodes((nds) => applyNodeChanges(changes, nds));
    }
    // 選択や初回の大きさ計測は「変更」に数えない
    if (changes.some((c) => c.type === "position" || c.type === "remove" || c.type === "add"
      || (c.type === "dimensions" && c.resizing !== undefined))) {
      setDirty(true);
    }
  }, [setDirty, checkpoint]);

  const onEdgesChange = useCallback((changes: EdgeChange<LinkEdge>[]) => {
    if (changes.some((c) => c.type === "remove")) checkpoint();
    setEdges((eds) => applyEdgeChanges(changes, eds));
    if (changes.some((c) => c.type === "remove" || c.type === "add")) setDirty(true);
  }, [setDirty, checkpoint]);

  const onConnect = useCallback((c: Connection) => {
    if (!c.source || !c.target || c.source === c.target) return;
    // つないだ線を選択状態にして、すぐポート名を入力できるようにする
    const edge: LinkEdge = { id: newId("e"), source: c.source, target: c.target, type: "link", data: {}, selected: true };
    checkpoint();
    setNodes((nds) => nds.map((n) => (n.selected ? { ...n, selected: false } : n)));
    setEdges((eds) => [...eds.map((e) => (e.selected ? { ...e, selected: false } : e)), edge]);
    setDirty(true);
  }, [setDirty, checkpoint]);

  // 線をつなげられるノード（テキスト・グループ枠は不可）
  const CONNECTABLE = useMemo(() => new Set(["device", "unmanaged", "cloud", "shape", "segment", "point"]), []);

  // React Flow は相手の接続点 ● の近くで離したときだけ線をつなぐ。
  // 相手の箱の上ならどこで離してもつながるように、離した位置のノードを探して接続する
  const onConnectEnd = useCallback((event: MouseEvent | TouchEvent, state: FinalConnectionState) => {
    if (state.isValid || !state.fromNode) return;
    const pt = "changedTouches" in event ? event.changedTouches[0] : event;
    if (!pt) return;
    const el = document.elementFromPoint(pt.clientX, pt.clientY)?.closest(".react-flow__node");
    const targetId = el?.getAttribute("data-id");
    if (!targetId || targetId === state.fromNode.id) return;
    if (!CONNECTABLE.has(rf.getNode(targetId)?.type ?? "")) return;
    onConnect({ source: state.fromNode.id, target: targetId, sourceHandle: null, targetHandle: null });
  }, [CONNECTABLE, onConnect, rf]);

  const updateNode = useCallback((id: string, patch: Record<string, unknown>) => {
    checkpoint(`node:${id}:${Object.keys(patch).sort().join(",")}`);
    setNodes((nds) => nds.map((n) => (n.id === id ? ({ ...n, data: { ...n.data, ...patch } } as TopoNode) : n)));
    setDirty(true);
  }, [setDirty, checkpoint]);

  const updateEdge = useCallback((id: string, patch: Partial<NonNullable<LinkEdge["data"]>>) => {
    checkpoint(`edge:${id}:${Object.keys(patch).sort().join(",")}`);
    setEdges((eds) => eds.map((e) => (e.id === id ? { ...e, data: { ...e.data, ...patch } } : e)));
    setDirty(true);
  }, [setDirty, checkpoint]);

  const removeSelected = useCallback(() => {
    checkpoint();
    const ids = new Set(nodes.filter((n) => n.selected).map((n) => n.id));
    setNodes((nds) => nds.filter((n) => !n.selected));
    setEdges((eds) => eds.filter((e) => !e.selected && !ids.has(e.source) && !ids.has(e.target)));
    setDirty(true);
  }, [nodes, setDirty, checkpoint]);

  /** 取り消し（back=true）・やり直し。選択は解除して戻す */
  const travel = useCallback((back: boolean) => {
    const h = history.current;
    const from = back ? h.past : h.future;
    const to = back ? h.future : h.past;
    const snap = from.pop();
    if (!snap) return;
    to.push({ nodes: nodesRef.current, edges: edgesRef.current });
    h.lastKey = "";
    setNodes(snap.nodes.map((n) => (n.selected ? { ...n, selected: false } : n)));
    setEdges(snap.edges.map((e) => (e.selected ? { ...e, selected: false } : e)));
    setDirty(h.past.length !== h.savedAt);
    syncHistory();
  }, [setDirty]);
  const undo = useCallback(() => travel(true), [travel]);
  const redo = useCallback(() => travel(false), [travel]);

  // Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y（入力欄では各欄の取り消しを優先する）
  useEffect(() => {
    if (!editing) return;
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))) return;
      const k = e.key.toLowerCase();
      if (k === "z" && !e.shiftKey) {
        e.preventDefault();
        undo();
      } else if ((k === "z" && e.shiftKey) || k === "y") {
        e.preventDefault();
        redo();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [editing, undo, redo]);

  const viewCenter = () => {
    const rect = wrapper.current!.getBoundingClientRect();
    return rf.screenToFlowPosition({ x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 });
  };

  const addNode = (node: TopoNode) => {
    checkpoint();
    setNodes((nds) => [...nds.map((n) => (n.selected ? { ...n, selected: false } : n)), { ...node, selected: true }]);
    setEdges((eds) => eds.map((e) => (e.selected ? { ...e, selected: false } : e)));
    setDirty(true);
  };

  const addDecoration = (kind: AddKind, shape: ShapeKind = "rounded") => {
    const c = viewCenter();
    if (kind === "shape") {
      const { w, h } = DEFAULT_SIZE.shape;
      addNode({
        id: newId("s"), type: "shape", position: { x: c.x - w / 2, y: c.y - h / 2 }, width: w, height: h, zIndex: -1,
        data: { label: "", shape, color: null, fill: null, borderStyle: null },
      } as ShapeNode);
    } else if (kind === "segment") {
      const { w, h } = DEFAULT_SIZE.segment;
      addNode({
        id: newId("sg"), type: "segment", position: { x: c.x - w / 2, y: c.y - h / 2 }, width: w, height: h,
        data: { label: "VLAN / サブネット" },
      } as SegmentNode);
    } else if (kind === "point") {
      addNode({
        id: newId("p"), type: "point", position: { x: c.x - POINT_SIZE / 2, y: c.y - POINT_SIZE / 2 }, data: {},
      } as PointNode);
    } else if (kind === "unmanaged") {
      addNode({
        id: newId("u"), type: "unmanaged",
        position: { x: c.x - DEVICE_NODE_SIZE.w / 2, y: c.y - DEVICE_NODE_SIZE.h / 2 },
        data: { label: "非管理機器", note: "", icon: null },
      } as UnmanagedNode);
    } else if (kind === "cloud") {
      const { w, h } = DEFAULT_SIZE.cloud;
      addNode({ id: newId("c"), type: "cloud", position: { x: c.x - w / 2, y: c.y - h / 2 }, width: w, height: h, data: { label: "Internet" } } as CloudNode);
    } else if (kind === "text") {
      addNode({ id: newId("t"), type: "text", position: { x: c.x - 40, y: c.y - 12 }, data: { label: "テキスト", fontSize: "m" } } as TextNode);
    } else {
      const { w, h } = DEFAULT_SIZE.area;
      addNode({ id: newId("g"), type: "area", position: { x: c.x - w / 2, y: c.y - h / 2 }, width: w, height: h, zIndex: -2, data: { label: "グループ" } } as AreaNode);
    }
  };

  const placedDeviceIds = useMemo(
    () => new Set(nodes.filter((n): n is DeviceNode => n.type === "device").map((n) => n.data.deviceId)),
    [nodes]
  );

  /**
   * 物理構成の配置を論理構成へコピーする（論理構成の編集中のみ）。保存済みの物理構成を使う
   * - 物理にあって論理に無い機器を同じ位置に追加（非管理機器・雲は同じ種類・名前のものが無ければ追加）
   * - moveExisting: 論理に既にある機器も物理と同じ位置へ動かす
   * - links: コピー・対応づけた機器どうしの線もコピーする（同じ2台の間に線が無いときだけ）
   */
  const copyFromPhysical = async (opts: { moveExisting: boolean; others: boolean; links: boolean }) => {
    if (!detail) return;
    const phys = toFlow(detail.data);
    const keyOf = (n: TopoNode): string | null => {
      if (n.type === "device") return `d:${(n as DeviceNode).data.deviceId}`;
      if (opts.others && (n.type === "unmanaged" || n.type === "cloud")) return `${n.type}:${(n.data as { label?: string }).label ?? ""}`;
      return null;
    };
    const existing = new Map<string, TopoNode>();
    nodes.forEach((n) => {
      const k = keyOf(n);
      if (k && !existing.has(k)) existing.set(k, n);
    });
    const idMap = new Map<string, string>(); // 物理のノード ID → 論理のノード ID
    const added: TopoNode[] = [];
    const moved = new Map<string, { x: number; y: number }>();
    for (const n of phys.nodes) {
      const k = keyOf(n);
      if (!k) continue;
      const cur = existing.get(k);
      if (cur) {
        idMap.set(n.id, cur.id);
        if (opts.moveExisting && (cur.position.x !== n.position.x || cur.position.y !== n.position.y)) {
          moved.set(cur.id, n.position);
        }
      } else {
        const id = newId(n.type === "device" ? "d" : n.type === "cloud" ? "c" : "u");
        idMap.set(n.id, id);
        added.push({ ...n, id, selected: true } as TopoNode);
      }
    }
    const linked = new Set(edges.map((e) => [e.source, e.target].sort().join("|")));
    const newEdges: LinkEdge[] = [];
    if (opts.links) {
      for (const e of phys.edges) {
        const s2 = idMap.get(e.source);
        const t2 = idMap.get(e.target);
        if (!s2 || !t2) continue;
        const key = [s2, t2].sort().join("|");
        if (linked.has(key)) continue;
        linked.add(key);
        newEdges.push({ ...e, id: newId("e"), source: s2, target: t2, selected: false });
      }
    }
    if (!added.length && !moved.size && !newEdges.length) {
      setNotice("コピーするものはありません（物理構成の機器はすべて同じ位置に配置済みです）");
      return;
    }
    checkpoint();
    setNodes((nds) => [
      ...nds.map((n) => {
        const p = moved.get(n.id);
        return p ? { ...n, position: p, selected: true } : n.selected ? { ...n, selected: false } : n;
      }),
      ...added,
    ]);
    setEdges((eds) => [...eds.map((e) => (e.selected ? { ...e, selected: false } : e)), ...newEdges]);
    setDirty(true);
    setNotice(`物理構成から ${added.length} 個を追加・${moved.size} 個を移動・線 ${newEdges.length} 本をコピーしました（保存で確定）`);
    const ids = added.filter((n): n is DeviceNode => n.type === "device").map((n) => n.data.deviceId)
      .filter((id) => !statuses[id]);
    if (ids.length) {
      try {
        const r = await api.post<Record<string, DeviceStatus>>("/topology/device-status", ids);
        setStatuses((prev) => ({ ...prev, ...r.data }));
      } catch {
        /* 次の定期更新で取得される */
      }
    }
  };

  const addDevice = async (deviceId: string, pos?: { x: number; y: number }) => {
    if (placedDeviceIds.has(deviceId)) return;
    const c = pos ?? viewCenter();
    addNode({
      id: newId("d"), type: "device",
      position: { x: c.x - DEVICE_NODE_SIZE.w / 2, y: c.y - DEVICE_NODE_SIZE.h / 2 },
      data: { deviceId },
    } as DeviceNode);
    if (!statuses[deviceId]) {
      try {
        const r = await api.post<Record<string, DeviceStatus>>("/topology/device-status", [deviceId]);
        setStatuses((prev) => ({ ...prev, ...r.data }));
      } catch {
        /* 次の定期更新で取得される */
      }
    }
  };

  const onDragOver = (e: DragEvent) => {
    if (!editing) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = "move";
  };
  const onDrop = (e: DragEvent) => {
    if (!editing) return;
    e.preventDefault();
    const id = e.dataTransfer.getData("application/x-netconfig-device");
    if (id) addDevice(id, rf.screenToFlowPosition({ x: e.clientX, y: e.clientY }));
  };

  // ---------------------------------------------------------------- 保存・破棄・出力
  const save = async () => {
    if (!detail) return;
    setSaving(true);
    setError("");
    // 保存中もキャンバスは編集できるので、送った内容と履歴の位置を控える
    const sent = fromFlow(nodes, edges, rf.getViewport());
    const h = history.current;
    h.sendingAt = h.past.length;
    h.lastKey = ""; // 保存の前後の入力は別々に取り消す
    try {
      // 表示中のキャンバスだけを保存する（もう一方は変わらない）
      const r = await api.put<MapDetail>(`/topology/maps/${mapId}`, {
        version: detail.version,
        [view === "logical" ? "logical" : "data"]: sent,
      });
      if (!mounted.current) {
        onChanged();
        return;
      }
      const now = fromFlow(nodesRef.current, edgesRef.current, sent.viewport!);
      applyDetail(r.data, { changed: JSON.stringify(now) !== JSON.stringify(sent) });
      setNotice("保存しました");
      onChanged();
    } catch (e) {
      setError(errorMessage(e));
      if ((e as { response?: { status?: number } }).response?.status === 409) setConflict(true);
    } finally {
      setSaving(false);
    }
  };

  const discard = () => {
    if (dirty && !window.confirm("保存していない変更を破棄して、保存済みの状態に戻しますか？")) return;
    load();
  };

  const deleteMap = async () => {
    if (!detail || !window.confirm(`構成図「${detail.name}」を削除しますか？（機器の登録は削除されません）`)) return;
    try {
      await api.delete(`/topology/maps/${mapId}`);
      onDeleted();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  /** 構成図全体を画像にする（選択枠や接続用の ● は含めない）。light=true は白背景（印刷・PDF 向け） */
  const renderImage = async (light: boolean): Promise<HTMLCanvasElement> => {
    if (!wrapper.current) throw new Error("構成図がありません");
    setNodes((nds) => nds.map((n) => (n.selected ? { ...n, selected: false } : n)));
    setEdges((eds) => eds.map((e) => (e.selected ? { ...e, selected: false } : e)));
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    const b = rf.getNodesBounds(nodes);
    // セグメントの名前や機器の補足はノードの外側にはみ出して描くため、余白を広めに取る
    const padX = 140;
    const padY = 60;
    const zoom = Math.min(1, 6000 / Math.max(b.width + padX * 2, b.height + padY * 2));
    const width = Math.ceil((b.width + padX * 2) * zoom);
    const height = Math.ceil((b.height + padY * 2) * zoom);
    const el = wrapper.current.querySelector<HTMLElement>(".react-flow__viewport");
    if (!el) throw new Error("構成図がありません");
    const canvas = await toCanvas(el, {
      // 白背景にするときは黒で描いて反転する（反転後に真っ白になるように）
      backgroundColor: light ? "#000000" : "#0f1117",
      // Web フォントの埋め込みはしない（書き出しの見た目を従来と同じにするため。日本語フォントは分割ファイルが多く、埋め込むと生成に時間がかかるおそれもある）
      skipFonts: true,
      width, height, pixelRatio: 2,
      style: {
        width: `${width}px`, height: `${height}px`,
        transform: `translate(${(padX - b.x) * zoom}px, ${(padY - b.y) * zoom}px) scale(${zoom})`,
      },
      filter: (n) => !(n instanceof HTMLElement && (n.classList.contains("react-flow__handle")
        || n.classList.contains("react-flow__resize-control"))),
    });
    if (!light) return canvas;
    // 画面の配色（濃い背景）を反転して白背景にする。色相を 180° 戻して機器・線の色味は保つ
    const out = document.createElement("canvas");
    out.width = canvas.width;
    out.height = canvas.height;
    const ctx = out.getContext("2d")!;
    ctx.filter = "invert(1) hue-rotate(180deg)";
    ctx.drawImage(canvas, 0, 0);
    return out;
  };

  const fileBase = () => `${(detail?.name ?? "topology").replace(/[\\/:*?"<>|]/g, "_")}_${VIEW_LABELS[view]}`;
  const download = (blob: Blob, name: string) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  const [exporting, setExporting] = useState(false);
  const exportAs = async (kind: "png" | "pdf" | "print", light = true) => {
    if (!detail || !nodes.length || exporting) return;
    setExporting(true);
    setError("");
    try {
      const canvas = await renderImage(kind === "png" ? light : true);
      const title = `${detail.name}（${VIEW_LABELS[view]}）`;
      const stamp = new Date().toLocaleString("ja-JP");
      if (kind === "png") {
        const blob = await new Promise<Blob | null>((r) => canvas.toBlob(r, "image/png"));
        if (!blob) throw new Error("画像を生成できませんでした");
        // 白背景は名前で区別できるようにする（PDF・印刷は常に白背景なので付けない）
        download(blob, `${fileBase()}${light ? "_白背景" : ""}.png`);
      } else if (kind === "pdf") {
        // PDF ライブラリは出力するときだけ読み込む
        const { jsPDF } = await import("jspdf");
        const landscape = canvas.width >= canvas.height;
        const pdf = new jsPDF({ orientation: landscape ? "landscape" : "portrait", unit: "mm", format: "a3" });
        const pw = pdf.internal.pageSize.getWidth();
        const ph = pdf.internal.pageSize.getHeight();
        const margin = 10;
        const header = 8;
        // 日本語フォントを同梱していないため、題名と日時は画像にして載せる
        const head = document.createElement("canvas");
        head.width = 2400;
        head.height = 60;
        const hc = head.getContext("2d")!;
        hc.fillStyle = "#ffffff";
        hc.fillRect(0, 0, head.width, head.height);
        hc.fillStyle = "#111111";
        hc.font = "bold 34px sans-serif";
        hc.textBaseline = "middle";
        hc.fillText(title, 0, 30);
        hc.font = "24px sans-serif";
        hc.fillStyle = "#555555";
        hc.textAlign = "right";
        hc.fillText(`NetConfig Manager ・ ${stamp}`, head.width, 30);
        pdf.addImage(head.toDataURL("image/png"), "PNG", margin, margin, pw - margin * 2, (pw - margin * 2) * head.height / head.width);
        const aw = pw - margin * 2;
        const ah = ph - margin * 2 - header - 2;
        const scale = Math.min(aw / canvas.width, ah / canvas.height);
        const w = canvas.width * scale;
        const h = canvas.height * scale;
        // 白背景の図は JPEG のほうがずっと小さい（PNG だと数 MB〜十数 MB になる）
        pdf.addImage(canvas.toDataURL("image/jpeg", 0.92), "JPEG", margin + (aw - w) / 2, margin + header + 2, w, h);
        download(pdf.output("blob"), `${fileBase()}.pdf`);
      } else {
        // 印刷用のページを別ウィンドウで開き、印刷ダイアログを出す（用紙の向きは図の縦横に合わせる）
        const landscape = canvas.width >= canvas.height;
        const w = window.open("", "_blank");
        if (!w) throw new Error("ポップアップがブロックされました。ブラウザの設定で許可してください");
        const esc = (t: string) => t.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
        w.document.write(`<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>@page{size:A3 ${landscape ? "landscape" : "portrait"};margin:10mm}
html,body{margin:0;background:#fff;color:#111;font-family:sans-serif}
header{display:flex;justify-content:space-between;align-items:baseline;font-size:12pt;margin-bottom:4mm}
header small{color:#555;font-size:9pt}
img{display:block;max-width:100%;max-height:${landscape ? "250mm" : "370mm"};margin:0 auto;object-fit:contain}</style></head>
<body><header><b>${esc(title)}</b><small>NetConfig Manager ・ ${esc(stamp)}</small></header>
<img src="${canvas.toDataURL("image/png")}" alt=""></body></html>`);
        w.document.close();
        const img = w.document.querySelector("img")!;
        const go = () => { w.focus(); w.print(); };
        if (img.complete) go(); else img.onload = go;
      }
    } catch (e) {
      setError(`出力に失敗しました: ${errorMessage(e)}`);
    } finally {
      setExporting(false);
    }
  };

  const toggleEditing = () => {
    if (editing && dirty && !window.confirm("保存していない変更があります。破棄して閲覧モードに戻りますか？")) return;
    if (editing && dirty) load(); // 破棄するので履歴もリセットされる（変更が無ければ履歴を残し、編集に戻ったとき続けて取り消せる）
    setEditing(!editing);
  };

  const renderEdges = useMemo(() => forRender(edges), [edges]);
  const ctx = useMemo(() => ({ statuses, editing }), [statuses, editing]);
  const selNodes = nodes.filter((n) => n.selected);
  const selEdges = edges.filter((e) => e.selected);

  /** 開けない構成図があるときの、一覧からの削除 */
  const deleteFromList = async (m: MapSummary) => {
    if (!window.confirm(`構成図「${m.name}」を削除しますか？（機器の登録は削除されません）`)) return;
    setDeleteError("");
    try {
      await api.delete(`/topology/maps/${m.id}`);
      onDeleted();
    } catch (e) {
      setDeleteError(errorMessage(e));
      if ((e as { response?: { status?: number } }).response?.status === 404) onChanged(); // もう無い: 一覧を読み直す
    }
  };

  if (!detail) {
    if (!error) return <div className="page-body">読み込み中...</div>;
    // 開けないときも、ほかの構成図へ切り替えられ、読めない構成図は一覧から削除できる
    return (
      <>
        <div className="page-header">
          <span className="page-title">構成図<HelpLink topic="topology" /></span>
          <select className="topo-map-select" value={mapId} onChange={(e) => onSwitch(e.target.value)} aria-label="構成図を選択">
            {maps.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
        </div>
        <div className="page-body">
          <p className="form-error">{error}{unreadable && canWrite && "（一覧から削除できます）"}</p>
          {deleteError && <p className="form-error">{deleteError}</p>}
          {!unreadable && <button className="btn" onClick={load}>再読み込み</button>}
          {unreadable && canWrite && (
            <table className="data-table" aria-label="構成図の一覧">
              <thead><tr><th>名前</th><th>要素数（物理・論理）</th><th>操作</th></tr></thead>
              <tbody>
                {maps.map((m) => (
                  <tr key={m.id}>
                    <td>{m.name}{m.id === mapId && <span className="badge badge-warning" style={{ marginLeft: 6 }}>開けません</span>}</td>
                    <td>{m.id === mapId ? "不明" : `${m.node_count}・${m.logical_node_count}`}</td>
                    <td>{m.id === mapId && <button className="btn btn-sm btn-danger" aria-label={`「${m.name}」を削除`} onClick={() => deleteFromList(m)}>削除</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </>
    );
  }

  return (
    <>
      {editingMeta && (
        <MapFormModal
          title="構成図の名前・説明"
          initial={{ name: detail.name, description: detail.description ?? "" }}
          onClose={() => setEditingMeta(false)}
          onSubmit={async (v) => {
            const r = await api.put<MapDetail>(`/topology/maps/${mapId}`, { version: detail.version, ...v });
            // 配置の編集内容は保ったまま、名前と version だけ反映する
            setDetail((d) => (d ? { ...d, name: r.data.name, description: r.data.description, version: r.data.version,
              updated_at: r.data.updated_at, updated_by: r.data.updated_by } : d));
            onChanged();
          }}
        />
      )}
      <div className="page-header topo-header">
        <div className="topo-header-left">
          <span className="page-title">構成図<HelpLink topic="topology" /></span>
          <select className="topo-map-select" value={mapId} onChange={(e) => onSwitch(e.target.value)} aria-label="構成図を選択">
            {maps.map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
          <div className="topo-view-tabs" role="tablist" aria-label="表示する構成">
            {(["physical", "logical"] as const).map((v) => (
              <button
                key={v} role="tab" aria-selected={view === v}
                className={`topo-view-tab${view === v ? " active" : ""}`} onClick={() => onSwitchView(v)}
              >
                {VIEW_LABELS[v]}
              </button>
            ))}
          </div>
          {canWrite && !editing && (
            <>
              <button className="btn" onClick={onCreate}>＋ 新規</button>
              <button className="btn" onClick={onDuplicate}>複製</button>
              <button className="btn" onClick={() => setEditingMeta(true)}>名前変更</button>
              <button className="btn btn-danger" onClick={deleteMap}>削除</button>
            </>
          )}
        </div>
        <div className="topo-header-right">
          {/* 通知はヘッダーの下に重ねて出す（並びに入れると、出入りのたびにボタンの位置がずれるため） */}
          {notice && <span className="topo-notice topo-notice-float" role="status">{notice}</span>}
          {editing && (
            <label className="form-check">
              <input type="checkbox" checked={snap} onChange={(e) => setSnap(e.target.checked)} />
              グリッドに吸着
            </label>
          )}
          <ExportMenu disabled={!nodes.length || exporting} busy={exporting} onExport={exportAs} />
          {canWrite && (
            editing ? (
              <>
                {/* 「未保存」の表示は常に同じ幅の枠を取り、出ても消えても右のボタンが動かないようにする */}
                <span className="topo-dirty-slot">{dirty && <span className="topo-dirty">未保存の変更あり</span>}</span>
                <button className="btn topo-undo" onClick={undo} disabled={!historyLen.past} title="取り消す（Ctrl+Z）" aria-label="取り消す">↶</button>
                <button className="btn topo-undo" onClick={redo} disabled={!historyLen.future} title="やり直す（Ctrl+Shift+Z / Ctrl+Y）" aria-label="やり直す">↷</button>
                <button className="btn" onClick={discard} disabled={!dirty || saving} title="保存済みの状態に戻す">変更を破棄</button>
                <button className="btn" onClick={toggleEditing} disabled={saving}>編集を終了</button>
                <button className="btn btn-primary topo-save" onClick={save} disabled={saving || !dirty}>
                  {saving ? "保存中..." : "保存"}
                </button>
              </>
            ) : (
              <button className="btn btn-primary" onClick={toggleEditing}>編集</button>
            )
          )}
        </div>
      </div>
      {error && (
        <div className="topo-error">
          {error}
          {conflict && <button className="btn" onClick={load}>再読み込み（自分の変更は破棄されます）</button>}
          <button className="link-btn" onClick={() => setError("")}>閉じる</button>
        </div>
      )}
      <div className="topo-main">
        <div className={`topo-canvas${editing ? " editing" : ""}`} ref={wrapper} onDragOver={onDragOver} onDrop={onDrop}>
          <TopologyContext.Provider value={ctx}>
            <ReactFlow<TopoNode, LinkEdge>
              nodes={nodes}
              edges={renderEdges}
              nodeTypes={nodeTypes}
              edgeTypes={edgeTypes}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onConnect={onConnect}
              onConnectEnd={onConnectEnd}
              onNodeDragStart={onNodeDragStart}
              onNodeDragStop={onNodeDragStop}
              onSelectionDragStart={() => checkpoint()}
              isValidConnection={(c) => c.source !== c.target}
              connectionMode={ConnectionMode.Loose}
              connectionRadius={30}
              nodesDraggable={editing}
              nodesConnectable={editing}
              edgesReconnectable={false}
              elementsSelectable
              deleteKeyCode={editing ? ["Delete", "Backspace"] : null}
              multiSelectionKeyCode={["Shift", "Control", "Meta"]}
              snapToGrid={editing && snap}
              snapGrid={[10, 10]}
              defaultViewport={docOf(detail).viewport ?? undefined}
              fitView={!docOf(detail).viewport}
              fitViewOptions={{ padding: 0.2, maxZoom: 1.2 }}
              minZoom={0.1}
              maxZoom={3}
              colorMode="dark"
              onlyRenderVisibleElements={false}
            >
              <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} color="#2a2f45" />
              <Controls showInteractive={false} />
              <MiniMap
                pannable zoomable
                nodeColor={(n) => (n.type === "area" || n.type === "shape" ? "transparent" : n.type === "device" ? "#4f8ef7"
                  : n.type === "unmanaged" ? "#5b6390" : n.type === "segment" ? "#34d399" : "#3a4060")}
                nodeStrokeColor={(n) => (n.type === "area" || n.type === "shape" ? "#4a5178" : "transparent")}
                maskColor="rgba(15,17,23,0.7)"
                style={{ background: "#1a1d27", width: 160, height: 110 }}
              />
            </ReactFlow>
          </TopologyContext.Provider>
          {!nodes.length && (
            <div className="topo-canvas-hint">
              {canWrite
                ? editing
                  ? view === "logical"
                    ? "右の一覧から機器・図形・セグメントを配置してください"
                    : "右の一覧から機器をドラッグして配置してください"
                  : `「編集」を押すと${VIEW_LABELS[view]}を描けます`
                : "この構成図にはまだ何も配置されていません"}
            </div>
          )}
        </div>
        <aside className="topo-panel">
          {selNodes.length + selEdges.length > 1 ? (
            <MultiPanel count={selNodes.length + selEdges.length} editing={editing} onDelete={removeSelected} />
          ) : selNodes.length === 1 ? (
            selNodes[0].type === "device" ? (
              <DevicePanel
                node={selNodes[0]} status={statuses[selNodes[0].data.deviceId]} editing={editing}
                onChange={(p) => updateNode(selNodes[0].id, p)} onRemove={removeSelected}
                onCollected={() => window.setTimeout(refreshStatus, 15_000)} notify={setNotice}
              />
            ) : selNodes[0].type === "shape" || selNodes[0].type === "segment" || selNodes[0].type === "point" ? (
              <DrawPanel node={selNodes[0]} editing={editing} onChange={(p) => updateNode(selNodes[0].id, p)} onRemove={removeSelected} />
            ) : selNodes[0].type === "unmanaged" ? (
              <UnmanagedPanel node={selNodes[0]} editing={editing} onChange={(p) => updateNode(selNodes[0].id, p)} onRemove={removeSelected} />
            ) : (
              <DecorationPanel node={selNodes[0]} editing={editing} onChange={(p) => updateNode(selNodes[0].id, p)} onRemove={removeSelected} />
            )
          ) : selEdges.length === 1 ? (
            <EdgePanel
              edge={selEdges[0]} nodes={nodes} statuses={statuses} editing={editing}
              onChange={(p) => updateEdge(selEdges[0].id, p)} onRemove={removeSelected}
            />
          ) : (
            <MapInfoPanel detail={detail} view={view} editing={editing} canWrite={canWrite} />
          )}
          {editing && (
            <Palette
              view={view} devices={devices} placed={placedDeviceIds}
              onAddDevice={(id) => addDevice(id)} onAddDecoration={addDecoration} onCopyPhysical={copyFromPhysical}
            />
          )}
        </aside>
      </div>
    </>
  );
}

// ============================================================ サイドパネル

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="topo-section">
      <p className="section-label">{title}</p>
      {children}
    </section>
  );
}

const STATE_BADGE = { ok: "badge-success", changed: "badge-warning", failed: "badge-danger", never: "badge-neutral" } as const;

function MapInfoPanel({
  detail, view, editing, canWrite,
}: { detail: MapDetail; view: ViewKind; editing: boolean; canWrite: boolean }) {
  return (
    <>
      <Section title={`構成図（${VIEW_LABELS[view]}）`}>
        <div className="topo-map-name">{detail.name}</div>
        {detail.description && <p className="topo-muted">{detail.description}</p>}
        <p className="topo-muted topo-small">
          最終更新 {formatTime(detail.updated_at)}{detail.updated_by ? `（${detail.updated_by}）` : ""}
        </p>
      </Section>
      <Section title="凡例（最後の収集結果）">
        <ul className="topo-legend">
          {(["ok", "changed", "failed", "never"] as const).map((s) => (
            <li key={s}><span className={`badge ${STATE_BADGE[s]}`}>{STATE_LABELS[s]}</span>
              <span className="topo-muted topo-small">
                {{ ok: "前回の収集は成功、変更なし", changed: "前回の収集で新しい世代を保存", failed: "前回の収集に失敗", never: "まだ収集していない" }[s]}
              </span>
            </li>
          ))}
        </ul>
        <p className="topo-muted topo-small">状態は30秒ごとに自動更新されます。</p>
      </Section>
      <Section title="操作">
        <ul className="topo-help">
          <li>機器をクリック: 詳細・ターミナル・変更履歴</li>
          <li>ホイール: 拡大縮小 / 背景をドラッグ: 移動</li>
          {editing ? (
            <>
              <li>機器の縁の ● から別の機器へドラッグ: 線を引く</li>
              <li>グループ枠をドラッグ: 中の機器も一緒に移動（Alt を押しながらで枠だけ）</li>
              {view === "logical" && (
                <>
                  <li>セグメントへ線を引くと、線上に垂直につながります</li>
                  <li>線を曲げたい・分岐させたいときは「中継点」を経由します</li>
                </>
              )}
              <li>Shift + ドラッグ: 範囲選択</li>
              <li>Delete: 選択したものを削除</li>
            </>
          ) : canWrite ? (
            <li>右上の「編集」で配置・線の追加ができます</li>
          ) : null}
        </ul>
      </Section>
    </>
  );
}

function DevicePanel({
  node, status, editing, onChange, onRemove, onCollected, notify,
}: {
  node: DeviceNode; status?: DeviceStatus; editing: boolean;
  onChange: (p: Record<string, unknown>) => void; onRemove: () => void; onCollected: () => void; notify: (s: string) => void;
}) {
  const navigate = useNavigate();
  const { can } = useAuth();
  const { label: platformLabel } = usePlatforms();
  const [busy, setBusy] = useState(false);
  const icon = node.data.icon ?? defaultIcon(status?.platform, status?.icon);
  const collect = async () => {
    setBusy(true);
    try {
      await api.post(`/devices/${node.data.deviceId}/collect`);
      notify("収集を開始しました");
      onCollected();
    } catch (e) {
      notify(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  if (!status) return <Section title="選択中の機器"><p className="topo-muted">読み込み中...</p></Section>;
  return (
    <Section title="選択中の機器">
      <div className="topo-dev-head">
        <span className="topo-dev-icon"><DeviceIconSvg icon={icon} size={22} /></span>
        <div>
          <div className="topo-map-name">{status.name}</div>
          <div className="topo-muted topo-small">{platformLabel(status.platform)} · {status.hostname}</div>
        </div>
      </div>
      <dl className="topo-kv">
        <dt>最後の収集</dt>
        <dd>
          <span className={`badge ${STATE_BADGE[status.status]}`}>{STATE_LABELS[status.status]}</span>{" "}
          {formatTime(status.last_collected_at)}
        </dd>
        {status.status === "failed" && status.last_message && (<><dt>エラー</dt><dd className="topo-err-msg">{status.last_message}</dd></>)}
        <dt>接続経路</dt><dd>{status.jump_host_name ? `踏み台経由（${status.jump_host_name}）` : "直接接続"}</dd>
        {!editing && node.data.note && (<><dt>補足</dt><dd>{node.data.note}</dd></>)}
        {can(PERM.COMPLIANCE_READ) && (
          <>
            <dt>コンプライアンス</dt>
            <dd>
              {status.violations > 0 ? (
                <button className="link-btn topo-err-msg" onClick={() => navigate(`/compliance?device=${status.id}`)}>
                  違反 {status.violations}件（最も重いもの: {{ high: "高", medium: "中", low: "低" }[status.violation_severity ?? "low"]}）
                </button>
              ) : "違反なし"}
            </dd>
          </>
        )}
        {!status.is_active && (<><dt>状態</dt><dd>無効（一括・スケジュール収集の対象外）</dd></>)}
      </dl>
      <div className="topo-actions">
        {can(PERM.TERMINAL) && (
          <button className="btn btn-primary" onClick={() => navigate(`/terminal/${status.id}`)}>ターミナルを開く</button>
        )}
        <div className="topo-actions-row">
          {can(PERM.CONFIG_READ) && (
            <button className="btn" onClick={() => navigate(`/history?device=${status.id}`)}>変更履歴</button>
          )}
          {can(PERM.COLLECT) && <button className="btn" onClick={collect} disabled={busy}>今すぐ収集</button>}
        </div>
      </div>
      {editing && (
        <>
          <div className="form-group" style={{ marginTop: 14 }}>
            <label className="form-label" htmlFor="dev-note">補足（任意・機器の下に表示）</label>
            <input id="dev-note" value={node.data.note ?? ""} maxLength={200} placeholder="例: Lo0 10.255.0.1 / コアL3"
              onChange={(e) => onChange({ note: e.target.value })} />
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="dev-icon">アイコン</label>
            <select id="dev-icon" value={node.data.icon ?? ""} onChange={(e) => onChange({ icon: (e.target.value || null) as DeviceIcon | null })}>
              <option value="">自動（{ICON_LABELS[defaultIcon(status.platform, status.icon)]}）</option>
              {Object.entries(ICON_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
          <button className="btn btn-danger" onClick={onRemove}>構成図から外す</button>
          <p className="topo-muted topo-small" style={{ marginTop: 6 }}>機器の登録は削除されません。</p>
        </>
      )}
    </Section>
  );
}

function ColorPicker({
  value, onChange, label, allowNone = false,
}: { value?: string | null; onChange: (c: string) => void; label: string; allowNone?: boolean }) {
  return (
    <div className="form-group">
      <span className="form-label">{label}</span>
      <div className="topo-swatches" role="radiogroup" aria-label={label}>
        {allowNone && (
          <button
            type="button" role="radio" aria-checked={!value} aria-label="なし" title="なし"
            className={`topo-swatch topo-swatch-none${!value ? " active" : ""}`} onClick={() => onChange("")}
          />
        )}
        {PALETTE.map((c) => (
          <button
            key={c} type="button" role="radio" aria-checked={value === c} aria-label={c}
            className={`topo-swatch${value === c ? " active" : ""}`} style={{ background: c }}
            onClick={() => onChange(c)}
          />
        ))}
      </div>
    </div>
  );
}

const DECOR_TITLE = {
  unmanaged: "非管理機器", cloud: "雲", text: "テキスト", area: "グループ枠", shape: "図形", segment: "セグメント", point: "中継点",
} as const;

type AddKind = "unmanaged" | "cloud" | "text" | "area" | "shape" | "segment" | "point";

const FILL_NONE = "";

/** 作図要素（図形・セグメント・中継点）のパネル */
function DrawPanel({
  node, editing, onChange, onRemove,
}: { node: ShapeNode | SegmentNode | PointNode; editing: boolean; onChange: (p: Record<string, unknown>) => void; onRemove: () => void }) {
  const title = node.type === "shape" ? `${SHAPE_LABELS[node.data.shape]}（図形）` : DECOR_TITLE[node.type];
  if (!editing) {
    const label = node.type === "point" ? "" : node.data.label;
    return <Section title={`選択中: ${title}`}>{label ? <p style={{ whiteSpace: "pre-wrap" }}>{label}</p> : null}</Section>;
  }
  return (
    <Section title={`選択中: ${title}`}>
      {node.type !== "point" && (
        <div className="form-group">
          <label className="form-label" htmlFor="draw-label">{node.type === "segment" ? "名前（VLAN・サブネットなど）" : "文字"}</label>
          <textarea id="draw-label" rows={2} value={node.data.label} maxLength={500}
            placeholder={node.type === "segment" ? "例: VLAN10 192.168.10.0/24" : "例: OSPF Area 0 / DMZ"}
            onChange={(e) => onChange({ label: e.target.value })} />
        </div>
      )}
      {node.type === "shape" && (
        <>
          <div className="topo-form-row">
            <div className="form-group">
              <label className="form-label" htmlFor="draw-shape">形</label>
              <select id="draw-shape" value={node.data.shape} onChange={(e) => onChange({ shape: e.target.value as ShapeKind })}>
                {Object.entries(SHAPE_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
            <div className="form-group">
              <label className="form-label" htmlFor="draw-border">枠線</label>
              <select id="draw-border" value={node.data.borderStyle ?? "solid"} onChange={(e) => onChange({ borderStyle: e.target.value as LineStyle })}>
                <option value="solid">実線</option><option value="dashed">破線</option><option value="dotted">点線</option>
              </select>
            </div>
          </div>
          <div className="form-group">
            <label className="form-label" htmlFor="draw-size">文字の大きさ</label>
            <select id="draw-size" value={node.data.fontSize ?? "m"} onChange={(e) => onChange({ fontSize: e.target.value as FontSize })}>
              <option value="s">小</option><option value="m">中</option><option value="l">大</option><option value="xl">特大</option>
            </select>
          </div>
          <ColorPicker label="塗り" value={node.data.fill ?? FILL_NONE} allowNone
            onChange={(fill) => onChange({ fill: fill || null })} />
        </>
      )}
      <ColorPicker label={node.type === "shape" ? "枠線・文字の色" : "色"} value={node.data.color} onChange={(color) => onChange({ color })} />
      {node.type === "segment" && (
        <p className="topo-muted topo-small">端をドラッグして長さを変えられます（縦長にすると縦のセグメントになります）。</p>
      )}
      {node.type === "shape" && <p className="topo-muted topo-small">選択中に四隅をドラッグすると大きさを変えられます。</p>}
      {node.type === "point" && <p className="topo-muted topo-small">線の折り曲げ・分岐に使います。縁の ● から線を引けます。</p>}
      <button className="btn btn-danger" onClick={onRemove} style={{ marginTop: 8 }}>削除</button>
    </Section>
  );
}

function UnmanagedPanel({
  node, editing, onChange, onRemove,
}: { node: UnmanagedNode; editing: boolean; onChange: (p: Record<string, unknown>) => void; onRemove: () => void }) {
  const icon = node.data.icon ?? "other";
  const head = (
    <div className="topo-dev-head">
      <span className="topo-dev-icon"><DeviceIconSvg icon={icon} size={22} /></span>
      <div>
        <div className="topo-map-name">{node.data.label || "非管理機器"}</div>
        <div className="topo-muted topo-small">{node.data.note || "補足なし"}</div>
      </div>
    </div>
  );
  if (!editing) {
    return (
      <Section title="選択中: 非管理機器">
        {head}
        <p className="topo-muted topo-small" style={{ marginTop: 10 }}>
          この構成図にだけ描いている機器です（デバイス管理には登録されていないため、収集・ターミナルの対象外）。
        </p>
      </Section>
    );
  }
  return (
    <Section title="選択中: 非管理機器">
      <div className="form-group">
        <label className="form-label" htmlFor="um-name">名前</label>
        <input id="um-name" value={node.data.label} maxLength={500} placeholder="例: ISPルーター / 2F ハブ"
          onChange={(e) => onChange({ label: e.target.value })} />
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor="um-note">補足（任意）</label>
        <input id="um-note" value={node.data.note ?? ""} maxLength={200} placeholder="例: 192.168.1.1 / 型番 / 管理会社"
          onChange={(e) => onChange({ note: e.target.value })} />
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor="um-icon">アイコン</label>
        <select id="um-icon" value={icon} onChange={(e) => onChange({ icon: e.target.value as DeviceIcon })}>
          {Object.entries(ICON_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      <p className="topo-muted topo-small">縁の ● から他の機器へドラッグすると線を引けます。</p>
      <button className="btn btn-danger" onClick={onRemove} style={{ marginTop: 8 }}>削除</button>
    </Section>
  );
}

function DecorationPanel({
  node, editing, onChange, onRemove,
}: { node: CloudNode | TextNode | AreaNode; editing: boolean; onChange: (p: Record<string, unknown>) => void; onRemove: () => void }) {
  const title = DECOR_TITLE[node.type];
  if (!editing) {
    return <Section title={`選択中: ${title}`}><p style={{ whiteSpace: "pre-wrap" }}>{node.data.label || "（文字なし）"}</p></Section>;
  }
  return (
    <Section title={`選択中: ${title}`}>
      <div className="form-group">
        <label className="form-label" htmlFor="decor-label">文字</label>
        <textarea id="decor-label" rows={node.type === "text" ? 3 : 2} value={node.data.label}
          onChange={(e) => onChange({ label: e.target.value })} />
      </div>
      {node.type === "text" && (
        <div className="form-group">
          <label className="form-label" htmlFor="decor-size">文字の大きさ</label>
          <select id="decor-size" value={node.data.fontSize ?? "m"} onChange={(e) => onChange({ fontSize: e.target.value as FontSize })}>
            <option value="s">小</option><option value="m">中</option><option value="l">大</option><option value="xl">特大</option>
          </select>
        </div>
      )}
      <ColorPicker label="色" value={node.data.color} onChange={(color) => onChange({ color })} />
      {node.type !== "text" && <p className="topo-muted topo-small">選択中に四隅をドラッグすると大きさを変えられます。</p>}
      <button className="btn btn-danger" onClick={onRemove} style={{ marginTop: 8 }}>削除</button>
    </Section>
  );
}

function EdgePanel({
  edge, nodes, statuses, editing, onChange, onRemove,
}: {
  edge: LinkEdge; nodes: TopoNode[]; statuses: Record<string, DeviceStatus>; editing: boolean;
  onChange: (p: Partial<NonNullable<LinkEdge["data"]>>) => void; onRemove: () => void;
}) {
  const name = (id: string) => {
    const n = nodes.find((x) => x.id === id);
    if (!n) return "?";
    if (n.type === "device") return statuses[n.data.deviceId]?.name ?? "機器";
    if (n.type === "point") return DECOR_TITLE.point;
    return n.data.label.split("\n")[0] || DECOR_TITLE[n.type];
  };
  const d = edge.data ?? {};
  const a = name(edge.source);
  const b = name(edge.target);
  if (!editing) {
    return (
      <Section title="選択中の接続線">
        <dl className="topo-kv">
          <dt>{a}</dt><dd className="mono">{d.sourcePort || "—"}</dd>
          <dt>{b}</dt><dd className="mono">{d.targetPort || "—"}</dd>
          {d.label && (<><dt>ラベル</dt><dd>{d.label}</dd></>)}
        </dl>
      </Section>
    );
  }
  return (
    <Section title="選択中の接続線">
      <div className="form-group">
        <label className="form-label" htmlFor="port-a">{a} 側のポート</label>
        <input id="port-a" className="mono" value={d.sourcePort ?? ""} maxLength={64} placeholder="例: Gi1/0/48"
          onChange={(e) => onChange({ sourcePort: e.target.value })} />
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor="port-b">{b} 側のポート</label>
        <input id="port-b" className="mono" value={d.targetPort ?? ""} maxLength={64} placeholder="例: ethernet1/1"
          onChange={(e) => onChange({ targetPort: e.target.value })} />
      </div>
      <div className="form-group">
        <label className="form-label" htmlFor="edge-label">ラベル（任意）</label>
        <input id="edge-label" value={d.label ?? ""} maxLength={500} placeholder="例: Po1 / 10G / VLAN 10"
          onChange={(e) => onChange({ label: e.target.value })} />
      </div>
      <div className="topo-form-row">
        <div className="form-group">
          <label className="form-label" htmlFor="edge-style">線の種類</label>
          <select id="edge-style" value={d.lineStyle ?? "solid"} onChange={(e) => onChange({ lineStyle: e.target.value as LineStyle })}>
            <option value="solid">実線</option>
            <option value="dashed">破線</option>
            <option value="dotted">点線</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="edge-width">太さ</label>
          <select id="edge-width" value={d.width ?? "normal"} onChange={(e) => onChange({ width: e.target.value as LineWidth })}>
            <option value="thin">細い</option>
            <option value="normal">普通</option>
            <option value="thick">太い</option>
          </select>
        </div>
      </div>
      <div className="topo-form-row">
        <div className="form-group">
          <label className="form-label" htmlFor="edge-routing">経路</label>
          <select id="edge-routing" value={d.routing ?? "straight"} onChange={(e) => onChange({ routing: e.target.value as Routing })}>
            <option value="straight">直線</option>
            <option value="step">カギ線</option>
            <option value="curve">曲線</option>
          </select>
        </div>
        <div className="form-group">
          <label className="form-label" htmlFor="edge-arrow">矢印</label>
          <select id="edge-arrow" value={d.arrow ?? "none"} onChange={(e) => onChange({ arrow: e.target.value as Arrow })}>
            <option value="none">なし</option>
            <option value="end">{b} 側</option>
            <option value="start">{a} 側</option>
            <option value="both">両方</option>
          </select>
        </div>
      </div>
      <ColorPicker label="色" value={d.color} onChange={(color) => onChange({ color })} />
      <button className="btn btn-danger" onClick={onRemove}>線を削除</button>
    </Section>
  );
}

function MultiPanel({ count, editing, onDelete }: { count: number; editing: boolean; onDelete: () => void }) {
  return (
    <Section title="複数選択">
      <p>{count} 個を選択中</p>
      {editing && (
        <>
          <p className="topo-muted topo-small" style={{ margin: "6px 0 10px" }}>ドラッグでまとめて移動できます。</p>
          <button className="btn btn-danger" onClick={onDelete}>選択したものを削除</button>
        </>
      )}
    </Section>
  );
}

/** 書き出しメニュー（PNG は画面の配色・白背景、PDF・印刷は白背景） */
function ExportMenu({ disabled, busy, onExport }: {
  disabled: boolean; busy: boolean; onExport: (kind: "png" | "pdf" | "print", light?: boolean) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [open]);
  const pick = (kind: "png" | "pdf" | "print", light?: boolean) => {
    setOpen(false);
    onExport(kind, light);
  };
  return (
    <div className="topo-export" ref={ref}>
      <button className="btn topo-export-btn" disabled={disabled} onClick={() => setOpen(!open)} aria-haspopup="menu" aria-expanded={open}>
        {busy ? "出力中..." : "書き出し ▾"}
      </button>
      {open && (
        <div className="topo-export-menu" role="menu">
          <button role="menuitem" onClick={() => pick("png", false)}>PNG（画面の配色）</button>
          <button role="menuitem" onClick={() => pick("png", true)}>PNG（白背景）</button>
          <button role="menuitem" onClick={() => pick("pdf")}>PDF（A3・白背景）</button>
          <button role="menuitem" onClick={() => pick("print")}>印刷...</button>
        </div>
      )}
    </div>
  );
}

function Palette({
  view, devices, placed, onAddDevice, onAddDecoration, onCopyPhysical,
}: {
  view: ViewKind; devices: DeviceItem[]; placed: Set<string>;
  onAddDevice: (id: string) => void; onAddDecoration: (k: AddKind, shape?: ShapeKind) => void;
  onCopyPhysical: (opts: { moveExisting: boolean; others: boolean; links: boolean }) => void;
}) {
  const [copyOpts, setCopyOpts] = useState({ moveExisting: false, others: true, links: false });
  const [q, setQ] = useState("");
  const [group, setGroup] = useState("");
  // 未配置の機器があるグループだけを選択肢にする（"" = すべて、"__none__" = 未分類）
  const unplaced = devices.filter((d) => !placed.has(d.id));
  const groupOptions = [...new Map(unplaced.filter((d) => d.group_id).map((d) => [d.group_id!, d.group_name ?? ""])).entries()]
    .sort((a, b) => a[1].localeCompare(b[1], "ja"));
  const rest = unplaced
    .filter((d) => !group || (group === "__none__" ? !d.group_id : d.group_id === group))
    .filter((d) => !q || `${d.name} ${d.hostname}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <>
      <Section title="追加">
        <div className="topo-decor-buttons">
          <button className="btn topo-add-unmanaged" onClick={() => onAddDecoration("unmanaged")}>＋ 非管理機器</button>
          <button className="btn" onClick={() => onAddDecoration("cloud")}>雲</button>
          <button className="btn" onClick={() => onAddDecoration("text")}>テキスト</button>
          <button className="btn" onClick={() => onAddDecoration("area")}>グループ枠</button>
        </div>
      </Section>
      {view === "logical" && (
        <Section title="物理構成からコピー">
          <p className="topo-muted topo-small" style={{ marginBottom: 6 }}>
            保存済みの物理構成の機器を、同じ位置に配置します。
          </p>
          <label className="form-check topo-small">
            <input type="checkbox" checked={copyOpts.others} onChange={(e) => setCopyOpts({ ...copyOpts, others: e.target.checked })} />
            非管理機器・雲も含める
          </label>
          <label className="form-check topo-small">
            <input type="checkbox" checked={copyOpts.moveExisting} onChange={(e) => setCopyOpts({ ...copyOpts, moveExisting: e.target.checked })} />
            配置済みの機器も物理構成の位置へ移動
          </label>
          <label className="form-check topo-small">
            <input type="checkbox" checked={copyOpts.links} onChange={(e) => setCopyOpts({ ...copyOpts, links: e.target.checked })} />
            接続線もコピー
          </label>
          <button className="btn" style={{ marginTop: 6, width: "100%" }} onClick={() => onCopyPhysical(copyOpts)}>物理構成から配置をコピー</button>
        </Section>
      )}
      {view === "logical" && (
        <Section title="作図">
          <div className="topo-shape-buttons">
            {(Object.keys(SHAPE_LABELS) as ShapeKind[]).map((k) => (
              <button key={k} className="btn topo-shape-btn" onClick={() => onAddDecoration("shape", k)} title={`${SHAPE_LABELS[k]}を追加`}>
                <ShapeIcon shape={k} />{SHAPE_LABELS[k]}
              </button>
            ))}
          </div>
          <div className="topo-decor-buttons" style={{ marginTop: 6 }}>
            <button className="btn" onClick={() => onAddDecoration("segment")}>セグメント</button>
            <button className="btn" onClick={() => onAddDecoration("point")}>中継点</button>
          </div>
          <p className="topo-muted topo-small" style={{ marginTop: 6 }}>
            線は選択すると矢印・カギ線・曲線・太さを変えられます。
          </p>
        </Section>
      )}
      <Section title={`未配置の機器（${devices.length - placed.size}）`}>
        {groupOptions.length > 0 && (
          <select value={group} onChange={(e) => setGroup(e.target.value)} aria-label="グループで絞り込み" style={{ marginBottom: 6 }}>
            <option value="">すべてのグループ</option>
            {groupOptions.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            {unplaced.some((d) => !d.group_id) && <option value="__none__">未分類</option>}
          </select>
        )}
        <input placeholder="名前・IPで絞り込み" value={q} onChange={(e) => setQ(e.target.value)} aria-label="未配置の機器を絞り込み" style={{ marginBottom: 8 }} />
        {rest.length === 0 ? (
          <p className="topo-muted topo-small">{devices.length ? "すべて配置済みです" : "機器が登録されていません"}</p>
        ) : (
          <ul className="topo-device-list">
            {rest.map((d) => (
              <li key={d.id}>
                <button
                  className="topo-device-item"
                  draggable
                  onDragStart={(e) => {
                    e.dataTransfer.setData("application/x-netconfig-device", d.id);
                    e.dataTransfer.effectAllowed = "move";
                  }}
                  onClick={() => onAddDevice(d.id)}
                  title="ドラッグして配置（クリックで中央に配置）"
                >
                  <span className="topo-grip" aria-hidden="true">⋮⋮</span>
                  <span className="topo-device-item-name">{d.name}</span>
                  <span className="topo-muted topo-small">{d.hostname}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

function ShapeIcon({ shape }: { shape: ShapeKind }) {
  const c = { fill: "none", stroke: "currentColor", strokeWidth: 1.6 };
  return (
    <svg width="16" height="12" viewBox="0 0 16 12" aria-hidden="true">
      {shape === "ellipse" ? <ellipse cx="8" cy="6" rx="7" ry="5" {...c} />
        : shape === "diamond" ? <polygon points="8,1 15,6 8,11 1,6" {...c} />
        : <rect x="1" y="1" width="14" height="10" rx={shape === "rounded" ? 3 : 0} {...c} />}
    </svg>
  );
}
