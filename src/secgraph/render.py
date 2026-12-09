"""Four renderers over one selected graph.

text / json / dot / html all call Graph.select() with the same arguments, so
the same command can never produce different conclusions in two formats --
the exact defect that hit four sibling repos on 2026-12-06.
"""

from __future__ import annotations

import html
import json

from secgraph.model import Graph, Node

_CONF_MARK = {"corroborated": "CORROBORATED", "single-source": "single"}
_COLORS = {
    "critical": "#b91c1c",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#6b7280",
}


def render_text(graph: Graph, min_severity: str = "info", only_corroborated: bool = False) -> str:
    nodes, edges = graph.select(min_severity, only_corroborated)
    lines = ["secgraph: cross-tool evidence graph", ""]
    lines.append(
        f"  sources={len(graph.sources)} findings={graph.finding_count} "
        f"nodes={len(nodes)} edges={len(edges)} suppressed={graph.as_dict(min_severity, only_corroborated)['suppressed']}"
    )
    lines.append("")
    if not nodes:
        lines.append("no findings at this threshold")
    for node in nodes:
        tags = " ".join(sorted({f.rule_id for f in node.findings}))
        lines.append(
            f"  [{_CONF_MARK[node.confidence]}] {node.severity.upper():8} {node.site} "
            f"{node.category}  {node.id}"
        )
        lines.append(f"      tools: {', '.join(node.tools)}  rules: {tags}")
        for finding in node.findings:
            lines.append(f"        - {finding.tool}/{finding.rule_id}: {finding.message[:100]}")
    corroborated = [e for e in edges if e.kind == "corroborates"]
    if corroborated:
        lines.append("")
        lines.append("  corroborated pairs:")
        for edge in corroborated:
            lines.append(f"    {edge.src} <-> {edge.dst}: {edge.why}")
    links = [e for e in edges if e.kind == "evidence-link"]
    if links:
        lines.append("")
        lines.append("  evidence links:")
        for edge in links:
            lines.append(f"    {edge.src} -> {edge.dst}: {edge.why}")
    if graph.notes:
        lines.append("")
        lines.append("  notes:")
        for note in graph.notes:
            lines.append(f"    - {note}")
    if graph.errors:
        lines.append("")
        lines.append("  errors:")
        for error in graph.errors:
            lines.append(f"    ! {error}")
    return "\n".join(lines)


def render_json(graph: Graph, min_severity: str = "info", only_corroborated: bool = False) -> str:
    return json.dumps(graph.as_dict(min_severity, only_corroborated), indent=2, ensure_ascii=False)


def render_dot(graph: Graph, min_severity: str = "info", only_corroborated: bool = False) -> str:
    nodes, edges = graph.select(min_severity, only_corroborated)
    lines = [
        "digraph secgraph {",
        "  rankdir=LR;",
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
    ]
    for node in nodes:
        color = _COLORS.get(node.severity, "#6b7280")
        shape = "doubleoctagon" if node.confidence == "corroborated" else "box"
        label = f"{node.id}\\n{node.site}\\n{node.category} [{node.severity}]\\n{', '.join(node.tools)}"
        lines.append(
            f'  "{node.id}" [label="{label}", fillcolor={color}, '
            f'fontcolor=white, shape={shape}];'
        )
    for edge in edges:
        if edge.kind == "corroborates":
            lines.append(
                f'  "{edge.src}" -> "{edge.dst}" [dir=none, color="#7c3aed", '
                f'label="corroborated", fontsize=9];'
            )
        else:
            lines.append(
                f'  "{edge.src}" -> "{edge.dst}" [color="#0891b2", '
                f'label="evidence", fontsize=9];'
            )
    lines.append("}")
    return "\n".join(lines)


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(graph: Graph, min_severity: str = "info", only_corroborated: bool = False) -> str:
    """Self-contained HTML: inline SVG, no JS libraries, no network assets."""
    nodes, edges = graph.select(min_severity, only_corroborated)
    by_id = {n.id: n for n in nodes}

    # Deterministic two-column layout: corroborated nodes on the left,
    # single-source on the right. Edges are drawn as straight SVG lines.
    left = [n for n in nodes if n.confidence == "corroborated"]
    right = [n for n in nodes if n.confidence == "single-source"]
    positions: dict[str, tuple[int, int]] = {}
    y_gap = 96
    for i, node in enumerate(left):
        positions[node.id] = (180, 60 + i * y_gap)
    for i, node in enumerate(right):
        positions[node.id] = (620, 60 + i * y_gap)
    height = max(240, 60 + max(len(left), len(right)) * y_gap + 40)
    width = 820

    svg: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" '
        'xmlns="http://www.w3.org/2000/svg" role="img" '
        'aria-label="cross-tool evidence graph">',
        '<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" '
        'orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#0891b2"/></marker></defs>',
        '<rect width="100%" height="100%" fill="#f8fafc"/>',
        '<text x="180" y="28" font-family="Helvetica" font-size="13" font-weight="bold" '
        'fill="#6d28d9">CORROBORATED (2+ tools)</text>',
        '<text x="620" y="28" font-family="Helvetica" font-size="13" font-weight="bold" '
        'fill="#475569">SINGLE SOURCE</text>',
    ]
    for edge in edges:
        if edge.src not in positions or edge.dst not in positions:
            continue
        x1, y1 = positions[edge.src]
        x2, y2 = positions[edge.dst]
        color = "#7c3aed" if edge.kind == "corroborates" else "#0891b2"
        marker = "" if edge.kind == "corroborates" else ' marker-end="url(#arrow)"'
        svg.append(
            f'<line x1="{x1+10}" y1="{y1}" x2="{x2-10}" y2="{y2}" '
            f'stroke="{color}" stroke-width="2"{marker}/>'
        )

    for node in nodes:
        x, y = positions[node.id]
        color = _COLORS.get(node.severity, "#6b7280")
        stroke = "#6d28d9" if node.confidence == "corroborated" else "#94a3b8"
        rules = ", ".join(sorted({f.rule_id for f in node.findings}))
        label = f"{node.id}  {node.site}"
        detail = f"{node.category} · {node.severity} · {', '.join(node.tools)}"
        svg.append(
            f'<g><title>{_esc(label)} — {_esc(detail)}</title>'
            f'<rect x="{x}" y="{y-22}" width="230" height="52" rx="8" '
            f'fill="{color}" stroke="{stroke}" stroke-width="2"/>'
            f'<text x="{x+10}" y="{y-2}" font-family="Helvetica" font-size="12" '
            f'font-weight="bold" fill="white">{_esc(label)}</text>'
            f'<text x="{x+10}" y="{y+17}" font-family="Helvetica" font-size="10" '
            f'fill="white">{_esc(detail)}</text>'
            f'<text x="{x+10}" y="{y+30}" font-family="Helvetica" font-size="9" '
            f'fill="white">{_esc(rules[:40])}</text></g>'
        )
    svg.append("</svg>")

    note_html = "".join(
        f"<li>{_esc(n)}</li>" for n in graph.notes + [f"ERROR: {e}" for e in graph.errors]
    )
    icon = "◆"  # corroborated marker, drawn as a glyph not an emoji
    return f"""<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8">
<title>secgraph — cross-tool evidence graph</title>
<style>
body{{font-family:Helvetica,Arial,sans-serif;margin:24px;color:#0f172a;background:#fff}}
h1{{font-size:20px;margin:0 0 4px}} p.sub{{color:#64748b;margin:0 0 16px}}
.meta{{font-size:13px;color:#475569;margin-bottom:16px}}
.notes{{font-size:12px;color:#475569;background:#f1f5f9;padding:12px 16px;border-radius:8px}}
.notes li{{margin:4px 0}} svg{{border:1px solid #e2e8f0;border-radius:8px}}
</style></head><body>
<h1>secgraph · 跨工具证据图谱</h1>
<p class="sub">同一处被多个工具同时报出 = 互证；单工具告警保留但不升级。</p>
<p class="meta">sources={len(graph.sources)} · findings={graph.finding_count} ·
nodes={len(nodes)} · edges={len(edges)} · {_esc(icon)} = 互证</p>
{"".join(svg)}
<div class="notes"><ul>{note_html}</ul></div>
</body></html>"""
