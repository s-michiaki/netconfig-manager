"""docs/monitoring/ の設定の例（Zabbix 7.0 のテンプレート・Prometheus の設定とアラート）の検査

- 形式が読めること（YAML・uuid の形と重複）
- 設定の例に出てくる netconfig_* の名前が、アプリが /api/metrics に出す名前に全部含まれること
  （アプリ側の名前を変えたときの、設定の例の直し忘れに気づくため）
- Zabbix のトリガーの式が参照するアイテムのキーが、テンプレートに実在すること

Zabbix・Prometheus の実機での取り込みは、このテストでは確かめない（docs/monitoring/README.md）
"""
import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app
from app.services import metrics, system

ROOT = Path(__file__).resolve().parents[2]
MON = ROOT / "docs" / "monitoring"
ZBX = MON / "zabbix_template_netconfig_manager.yaml"
PROM = MON / "prometheus.yml.example"
ALERTS = MON / "prometheus_alerts.yml.example"

# backend だけをマウントしたコンテナで pytest を実行した場合は docs が無いので飛ばす
pytestmark = pytest.mark.skipif(not MON.is_dir(), reason="docs/monitoring が見つからない")

TOKEN = "m" * 8 + "Tok3n-" + "x" * 20
NAME = re.compile(r"\bnetconfig_[a-z_]+")


@pytest.fixture(scope="module")
def output_names():
    """実際の /api/metrics の出力に出る名前（# TYPE の行）"""
    mp = pytest.MonkeyPatch()
    mp.setattr(system, "ping_workers", lambda timeout=1.5: ["celery@test"])
    mp.setattr(settings, "METRICS_ENABLED", True)
    mp.setattr(settings, "METRICS_TOKEN", TOKEN)
    metrics.reset_cache()
    try:
        with TestClient(app) as c:
            r = c.get("/api/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
            assert r.status_code == 200, r.text
        return set(re.findall(r"^# TYPE (netconfig_\w+) ", r.text, re.M))
    finally:
        metrics.reset_cache()
        mp.undo()


@pytest.fixture(scope="module")
def known_names(output_names):
    """アプリが出しうる名前。条件によって出ない項目（SYSTEM_STALE_DAYS=0・Redis に届かないなど）もあるので、
    実際の出力に、services/metrics.py の reg.add("名前", ...) の名前を足す"""
    src = (ROOT / "backend" / "app" / "services" / "metrics.py").read_text(encoding="utf-8")
    declared = set(re.findall(r'reg\.add\(\s*"(netconfig_\w+)"', src))
    assert output_names <= declared, f"出力にあるのにソースから読めない名前: {output_names - declared}"
    assert {"netconfig_up", "netconfig_info", "netconfig_component_status"} <= output_names
    return output_names | declared


def zbx() -> dict:
    return yaml.safe_load(ZBX.read_text(encoding="utf-8"))


def walk(node):
    """入れ子の dict・list を全部たどる"""
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk(v)


def template() -> dict:
    return zbx()["zabbix_export"]["templates"][0]


# ---------------------------------------------------------------- Zabbix: 形式


def test_zabbix_export_header():
    d = zbx()["zabbix_export"]
    assert d["version"] == "7.0"
    assert d["template_groups"] and d["templates"]
    t = template()
    assert t["template"] and t["name"] and t["groups"]


def test_zabbix_uuids_are_32_hex_and_unique():
    uuids = [n["uuid"] for n in walk(zbx()) if "uuid" in n]
    assert len(uuids) > 20
    assert all(re.fullmatch(r"[0-9a-f]{32}", u) for u in uuids)
    assert len(uuids) == len(set(uuids)), "uuid が重複している"
    # 4 番目の組の先頭が 8・9・a・b、3 番目の組の先頭が 4（UUIDv4 から作ったもの）。公式のグループの uuid は対象外
    own = [u for u in uuids if u != "a571c0d144b14fd4a87a9d9b2aa9fcd6"]
    assert all(u[12] == "4" and u[16] in "89ab" for u in own)


def test_zabbix_token_macro_is_secret_and_empty():
    macros = {m["macro"]: m for m in template()["macros"]}
    tok = macros["{$NCM.TOKEN}"]
    assert tok["type"] == "SECRET_TEXT" and not tok.get("value")
    assert "{$NCM.URL}" in macros


def test_zabbix_master_item():
    items = {i["key"]: i for i in template()["items"]}
    m = items["ncm.metrics.get"]
    assert m["type"] == "HTTP_AGENT" and m["history"] == "0" and m["delay"] == "1m"
    assert m["url"] == "{$NCM.URL}/api/metrics"
    assert {"name": "Authorization", "value": "Bearer {$NCM.TOKEN}"} in m["headers"]
    # 依存アイテム・検出は、すべて親のアイテムから取る
    deps = [i for i in walk(template()) if i.get("type") == "DEPENDENT"]
    assert len(deps) > 15
    assert all(i["master_item"]["key"] == "ncm.metrics.get" for i in deps)


# ---------------------------------------------------------------- Zabbix: メトリクスの名前・キー


def zabbix_metric_names() -> set[str]:
    names = set()
    for n in walk(template()):
        if n.get("type") in ("PROMETHEUS_PATTERN", "PROMETHEUS_TO_JSON"):
            names.add(NAME.match(n["parameters"][0]).group(0))
    return names


def test_zabbix_patterns_use_names_the_app_outputs(known_names):
    used = zabbix_metric_names()
    assert len(used) >= 15
    assert used <= known_names, f"アプリが出さない名前: {used - known_names}"
    # 出力にある名前は、取りこぼさず使っている（設定の例に無い名前が増えたら、足すか、ここで除外する）
    assert known_names - used <= set(), f"テンプレートが使っていないメトリクス: {known_names - used}"


def keys_defined() -> set[str]:
    """アイテム・アイテムのプロトタイプのキー（プロトタイプは {#...} を含む形のまま）"""
    return {n["key"] for n in walk(template()) if "key" in n and "type" in n}


def test_zabbix_trigger_expressions_reference_existing_items():
    t = template()
    defined = keys_defined()
    exprs = [n["expression"] for n in walk(t) if "expression" in n and "priority" in n]
    assert len(exprs) >= 8
    template_name = t["template"]
    for e in exprs:
        refs = re.findall(r"\(/([^/]+)/([^,()]+(?:\[[^\]]*\])?)", e)
        assert refs, e
        for host, key in refs:
            assert host == template_name, e
            assert key in defined, f"式が参照するキーがテンプレートに無い: {key}"
    # 依存の指定（dependencies）の式も同じ
    for n in walk(t):
        for dep in n.get("dependencies", []) if isinstance(n, dict) else []:
            for _, key in re.findall(r"\(/([^/]+)/([^,()]+(?:\[[^\]]*\])?)", dep["expression"]):
                assert key in defined


def test_zabbix_macros_in_use_are_defined():
    text = ZBX.read_text(encoding="utf-8")
    defined = {m["macro"] for m in template()["macros"]}
    used = set(re.findall(r"\{\$NCM\.[A-Z_.]+\}", text))
    assert used <= defined, f"定義のないマクロ: {used - defined}"
    assert defined <= used, f"使っていないマクロ: {defined - used}"


def test_zabbix_trigger_names_and_priorities():
    prios = {"NOT_CLASSIFIED", "INFO", "WARNING", "AVERAGE", "HIGH", "DISASTER"}
    trig = [n for n in walk(template()) if "expression" in n and "priority" in n]
    assert any(re.search(r"nodata\(", n["expression"]) for n in trig), "データなしのトリガーが無い"
    for n in trig:
        assert n["priority"] in prios and n["name"] and n["description"]
    names = [n["name"] for n in trig]
    assert len(names) == len(set(names))


# ---------------------------------------------------------------- Prometheus


def test_prometheus_examples_are_yaml():
    p = yaml.safe_load(PROM.read_text(encoding="utf-8"))
    job = p["scrape_configs"][0]
    assert job["metrics_path"] == "/api/metrics" and job["scheme"] == "https"
    assert job["authorization"]["type"] == "Bearer" and job["authorization"]["credentials_file"]
    assert job["tls_config"]["ca_file"] and job["static_configs"][0]["targets"]
    a = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))
    rules = a["groups"][0]["rules"]
    assert len(rules) >= 8
    for r in rules:
        assert r["alert"] and r["expr"] and r["for"] and r["labels"]["severity"] and r["annotations"]["summary"]
    assert len({r["alert"] for r in rules}) == len(rules)


def test_prometheus_alert_metrics_exist(known_names):
    a = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))
    used = set()
    for r in a["groups"][0]["rules"]:
        used |= set(NAME.findall(r["expr"]))
    assert used and used <= known_names, f"アプリが出さない名前: {used - known_names}"
    # up{job="..."} の job 名は、scrape の例と一致している
    job = yaml.safe_load(PROM.read_text(encoding="utf-8"))["scrape_configs"][0]["job_name"]
    for r in a["groups"][0]["rules"]:
        for j in re.findall(r'job="([^"]+)"', r["expr"]):
            assert j == job


# ---------------------------------------------------------------- 取り込みの検査（Zabbix 7.0 は、値が文字列でないと止まる）


def test_zabbix_all_scalars_are_strings():
    """キー以外のスカラーが、すべて str（YAML が数値・真偽値・null に解釈したものが無い）"""
    bad = []

    def check(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                check(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                check(v, f"{path}[{i}]")
        elif not isinstance(node, str):
            bad.append((path, node))

    check(zbx(), "")
    assert not bad, f"文字列でない値（引用符を付ける）: {bad}"


# 出力が小数・負の値になりうるメトリクス（services/metrics.py）。value_type が UNSIGNED だと保存できず「未対応」になる
FLOAT_METRICS = {
    "netconfig_collect_last_success_age_seconds",  # 経過秒（小数）
    "netconfig_backup_last_success_age_seconds",  # 経過秒（小数）
    "netconfig_disk_free_ratio",  # 0〜1
    "netconfig_cert_days_left",  # 切れていれば負
    "netconfig_component_status",  # -1 を出す
}


def test_zabbix_numeric_items_with_fraction_or_negative_are_float():
    t = template()
    items = [n for n in walk(t) if n.get("type") == "DEPENDENT" and "preprocessing" in n]
    seen = set()
    for n in items:
        step = n["preprocessing"][0]
        if step["type"] != "PROMETHEUS_PATTERN":
            continue
        metric = NAME.match(step["parameters"][0]).group(0)
        assert n.get("value_type") in {"FLOAT", "UNSIGNED", "CHAR"}, f"{n['key']}: value_type を明記する"
        if metric in FLOAT_METRICS:
            assert n["value_type"] == "FLOAT", n["key"]
            seen.add(metric)
        if n["value_type"] == "CHAR":
            assert n.get("trends") == "0", n["key"]
    assert seen == FLOAT_METRICS


def test_zabbix_nodata_for_always_present_metric():
    exprs = [n["expression"] for n in walk(template()) if "expression" in n and "priority" in n]
    assert any("nodata(" in e and "ncm.devices.all" in e for e in exprs), "集計の値が出ていないことのトリガーが無い"


def test_prometheus_absent_rule_and_timeouts():
    rules = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))["groups"][0]["rules"]
    assert any(r["expr"].startswith("absent(netconfig_") for r in rules)
    job = yaml.safe_load(PROM.read_text(encoding="utf-8"))["scrape_configs"][0]
    to_s = lambda v: int(v.rstrip("s"))  # noqa: E731
    assert to_s(job["scrape_timeout"]) > metrics.COLLECT_TIMEOUT_SEC and to_s(job["scrape_timeout"]) <= to_s(job["scrape_interval"])
    macros = {m["macro"]: m.get("value") for m in template()["macros"]}
    assert to_s(macros["{$NCM.HTTP.TIMEOUT}"]) > metrics.COLLECT_TIMEOUT_SEC
    assert to_s(macros["{$NCM.HTTP.TIMEOUT}"]) <= 60  # Zabbix 7.0 の HTTP エージェントの上限
