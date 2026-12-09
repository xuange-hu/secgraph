"""Core correlation tests: the claim secgraph makes must be provable."""

from __future__ import annotations

import json

from secgraph.correlate import build_graph
from secgraph.demo import generate
from secgraph.ingest import infer_category, parse_sarif
from secgraph.model import Graph
from secgraph.render import render_dot, render_html, render_json, render_text


def _sarif(tool: str, rule: str, path: str, line: int, message: str, category: str) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": tool}},
                    "results": [
                        {
                            "ruleId": rule,
                            "level": "high",
                            "message": {"text": message},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": path},
                                        "region": {"startLine": line},
                                    }
                                }
                            ],
                            "properties": {"category": category, "severity": "high"},
                        }
                    ],
                }
            ],
        }
    )


def test_infer_category_from_rule_id():
    assert infer_category("SS001_SECRET") == "secret"
    assert infer_category("SHD071") == "transport"  # ssh hint
    assert infer_category("MYSTERY", explicit="Iac") == "iac"
    assert infer_category("NO_HINT_AT_ALL") == "other"


def test_two_tools_same_site_are_corroborated(tmp_path):
    a = tmp_path / "a.sarif"
    b = tmp_path / "b.sarif"
    a.write_text(_sarif("toolA", "R1", "main.tf", 12, "hardcoded secret", "secret"), encoding="utf-8")
    b.write_text(_sarif("toolB", "R2", "./main.tf", 12, "secret literal", "secret"), encoding="utf-8")
    graph = build_graph([str(a), str(b)])
    assert graph.finding_count == 2
    assert len(graph.nodes) == 1
    node = graph.nodes[0]
    assert node.confidence == "corroborated"
    assert node.tools == ["toolA", "toolB"]
    assert node.site == "main.tf:12"


def test_same_tool_two_rules_stay_single_source(tmp_path):
    a = tmp_path / "a.sarif"
    b = tmp_path / "b.sarif"
    a.write_text(_sarif("toolA", "R1", "main.tf", 12, "one", "secret"), encoding="utf-8")
    b.write_text(_sarif("toolA", "R2", "main.tf", 12, "two", "secret"), encoding="utf-8")
    graph = build_graph([str(a), str(b)])
    assert len(graph.nodes) == 1
    assert graph.nodes[0].confidence == "single-source"
    assert any("not counted as corroboration" in n for n in graph.notes)


def test_evidence_link_across_files(tmp_path):
    a = tmp_path / "a.sarif"
    b = tmp_path / "b.sarif"
    a.write_text(
        _sarif("tfguard", "TFG001", "main.tf", 12, "value defined at variables.tf:8", "secret"),
        encoding="utf-8",
    )
    b.write_text(_sarif("secretsweep", "SS014", "variables.tf", 8, "credential", "secret"), encoding="utf-8")
    graph = build_graph([str(a), str(b)])
    assert any(e.kind == "evidence-link" for e in graph.edges)
    edge = next(e for e in graph.edges if e.kind == "evidence-link")
    assert "variables.tf" in edge.why


def test_broken_sarif_is_visible_error_not_silent_skip(tmp_path):
    good = tmp_path / "good.sarif"
    bad = tmp_path / "bad.sarif"
    good.write_text(_sarif("toolA", "R1", "a.tf", 1, "x", "iac"), encoding="utf-8")
    bad.write_text("{broken", encoding="utf-8")
    graph = build_graph([str(good), str(bad)])
    assert len(graph.errors) == 1
    assert "invalid JSON" in graph.errors[0]
    assert len(graph.sources) == 1
    assert any("failed to parse" in n for n in graph.notes)


def test_parse_sarif_rejects_wrong_version():
    doc = json.dumps({"version": "2.0.0", "runs": []})
    try:
        parse_sarif(doc, "x.sarif")
    except ValueError as exc:
        assert "unsupported SARIF version" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_demo_shows_both_mechanisms_and_error(tmp_path):
    paths = generate(tmp_path / "demo")
    graph = build_graph(paths)
    assert graph.finding_count == 5  # 2 + 2 + 1 (broken contributes none)
    assert any(n.confidence == "corroborated" for n in graph.nodes)
    assert any(e.kind == "evidence-link" for e in graph.edges)
    assert len(graph.errors) == 1


def test_all_formats_agree_on_selection(tmp_path):
    paths = generate(tmp_path / "demo")
    graph = build_graph(paths)
    for severity in ("info", "high", "critical"):
        for corroborated in (False, True):
            payload = json.loads(render_json(graph, severity, corroborated))
            text = render_text(graph, severity, corroborated)
            dot = render_dot(graph, severity, corroborated)
            html_out = render_html(graph, severity, corroborated)
            assert payload["node_count"] == len(payload["nodes"])
            ids = {n["id"] for n in payload["nodes"]}
            assert all(f'"{nid}"' in dot for nid in ids)
            assert all(f">{nid}<" in html_out or nid in html_out for nid in ids)
            if payload["node_count"] == 0:
                assert "no findings at this threshold" in text


def test_suppressed_count_is_visible(tmp_path):
    paths = generate(tmp_path / "demo")
    graph = build_graph(paths)
    payload = json.loads(render_json(graph, "critical", False))
    assert payload["suppressed"] == payload["node_count"] * 0 + (len(graph.nodes) - payload["node_count"])
    assert "suppressed=" in render_text(graph, "critical", False)


def test_grouping_never_mutates_raw_findings(tmp_path):
    paths = generate(tmp_path / "demo")
    graph = build_graph(paths)
    assert sum(len(n.findings) for n in graph.nodes) == graph.finding_count
    assert isinstance(graph, Graph)
