import { describe, expect, it } from "vitest";
import { defaultIcon, forRender, fromFlow, toFlow, type LinkEdge, type TopologyData } from "../topology/model";

describe("構成図: defaultIcon", () => {
  it("指定したアイコンが有効ならそれを使い、未知の名前は無視する。無指定ならプラットフォームごとの既定（paloalto・fortinet はファイアウォール、juniper はルーター、それ以外はスイッチ）", () => {
    expect(defaultIcon("cisco_ios", "router")).toBe("router");
    expect(defaultIcon("cisco_ios", "no-such-icon")).toBe("switch");
    expect(defaultIcon("paloalto_panos")).toBe("firewall");
    expect(defaultIcon("fortinet")).toBe("firewall");
    expect(defaultIcon("juniper_junos")).toBe("router");
    expect(defaultIcon("cisco_ios")).toBe("switch");
    expect(defaultIcon(undefined)).toBe("switch");
  });
});

describe("構成図: API の形と画面の形の往復（toFlow → fromFlow）", () => {
  const data: TopologyData = {
    nodes: [
      { id: "n1", type: "device", x: 10, y: 20, device_id: "dev-1", icon: "router", note: "メモ" },
      { id: "n2", type: "unmanaged", x: 100.26, y: 200, label: "管理外 SW", note: null, icon: null },
      { id: "n3", type: "cloud", x: 0, y: 0, w: 300, h: 150, label: "インターネット", color: "#4f8ef7" },
      { id: "n4", type: "group", x: 5, y: 5, label: "拠点A", color: null },
      { id: "n5", type: "shape", x: 1, y: 2, w: 80, h: 40, label: "", shape: "diamond", color: null, fill: "#fff", border_style: "dashed", font_size: "l" },
      { id: "n6", type: "point", x: 7, y: 8, color: "#f87171" },
    ],
    edges: [
      { id: "e1", source: "n1", target: "n2", source_port: "Gi0/1", target_port: "Gi0/2", label: "VLAN10", color: null, line_style: "dashed", arrow: "both", routing: "step", width: "thick" },
    ],
    viewport: { x: 12.34, y: -5.57, zoom: 0.8333 },
  };

  it("サイズ・位置・設定がそのまま戻る（小数は 0.1 刻みに丸める）", () => {
    const { nodes, edges } = toFlow(data);
    const back = fromFlow(nodes, edges, data.viewport!);
    expect(back.nodes.find((n) => n.id === "n1")).toMatchObject({ type: "device", device_id: "dev-1", icon: "router", note: "メモ", x: 10, y: 20 });
    expect(back.nodes.find((n) => n.id === "n2")).toMatchObject({ x: 100.3, label: "管理外 SW", note: null });
    expect(back.nodes.find((n) => n.id === "n3")).toMatchObject({ type: "cloud", w: 300, h: 150, color: "#4f8ef7" });
    expect(back.nodes.find((n) => n.id === "n4")).toMatchObject({ type: "group", color: null });
    expect(back.nodes.find((n) => n.id === "n5")).toMatchObject({ shape: "diamond", fill: "#fff", border_style: "dashed", font_size: "l" });
    expect(back.edges[0]).toMatchObject({ source_port: "Gi0/1", target_port: "Gi0/2", label: "VLAN10", line_style: "dashed", arrow: "both", routing: "step", width: "thick" });
    expect(back.viewport).toEqual({ x: 12.3, y: -5.6, zoom: 0.833 });
  });

  it("既定の値（矢印なし・直線・標準の太さ）は null にして保存する。空白だけのポート・ラベルも null", () => {
    const { nodes, edges } = toFlow({
      nodes: data.nodes,
      edges: [{ id: "e2", source: "n1", target: "n2", source_port: "  ", label: "", arrow: "none", routing: "straight", width: "normal" }],
    });
    const back = fromFlow(nodes, edges, { x: 0, y: 0, zoom: 1 });
    expect(back.edges[0]).toMatchObject({ source_port: null, label: null, arrow: null, routing: null, width: null });
  });

});

describe("構成図: forRender（同じ 2 ノード間の線を平行にずらす番号と矢印）", () => {
  const edge = (id: string, source: string, target: string, arrow?: "none" | "end" | "start" | "both"): LinkEdge =>
    ({ id, source, target, type: "link", data: { arrow } });

  it("向きが逆でも同じ 2 ノード間は同じ組として数える", () => {
    const out = forRender([edge("a", "n1", "n2"), edge("b", "n2", "n1"), edge("c", "n1", "n3")]);
    expect(out.map((e) => [e.data?.parallelIndex, e.data?.parallelCount])).toEqual([[0, 2], [1, 2], [0, 1]]);
  });

  it("矢印は end・both で終点、start・both で始点に付ける", () => {
    const out = forRender([edge("a", "n1", "n2", "end"), edge("b", "n1", "n3", "start"), edge("c", "n1", "n4", "both"), edge("d", "n1", "n5")]);
    expect(out.map((e) => [!!e.markerStart, !!e.markerEnd])).toEqual([[false, true], [true, false], [true, true], [false, false]]);
  });
});
