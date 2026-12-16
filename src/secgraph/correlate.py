"""The three correlation passes that turn flat findings into a graph.

Pass 1 -- co-location: findings from *different tools* at the same file:line
          and category are corroborated into one node. This is the core value:
          N tools reporting the same weakness is evidence, not N tickets.
Pass 2 -- evidence links: a finding whose message/evidence names another
          node's file is linked to it. This recovers cross-file chains that no
          single scanner sees (e.g. a Terraform reference to a secret in vars).
Pass 3 -- visibility: every suppression and every single-source downgrade is
          written to Graph.notes so silence is never indistinguishable from
          "nothing was found".
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PurePosixPath

from secgraph.ingest import load_sarif
from secgraph.model import Edge, Finding, Graph, Node

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _clean_path(path: str) -> str:
    """Normalize separators and strip leading ./ so paths from different
    tools on different OSes compare equal."""
    normalized = str(path).replace("\\", "/")
    stripped = normalized[2:] if normalized.startswith("./") else normalized
    return PurePosixPath(stripped).as_posix()


def build_graph(paths: list[str], line_tolerance: int = 0) -> Graph:
    """Ingest SARIF files and correlate their findings into a Graph.

    Parse failures are collected into Graph.errors rather than aborting the
    whole merge: one broken report must not hide the other four ("silence
    is failure" cuts both ways).
    """
    graph = Graph()
    findings: list[Finding] = []
    for raw in paths:
        try:
            loaded = load_sarif(raw)
        except (ValueError, OSError, RecursionError, TypeError) as exc:
            graph.errors.append(str(exc))
            continue
        graph.sources.append(str(raw))
        findings.extend(loaded)
    graph.finding_count = len(findings)

    # --- Pass 1: co-location corroboration ---------------------------------
    # tolerance 0 groups by exact line. With a tolerance, key on path+category
    # only and chain-merge nearby lines below, so drift between tools
    # corroborates instead of silently staying split.
    buckets: dict[tuple[str, int, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        path = _clean_path(finding.path)
        key_line = finding.line if line_tolerance == 0 else 0
        buckets[(path, key_line, finding.category)].append(finding)

    clustered: list[Finding] = []
    for (path, bucket_line, category), members in sorted(buckets.items()):
        if line_tolerance:
            members = sorted(members, key=lambda f: f.line)
            groups: list[list[Finding]] = []
            current: list[Finding] = []
            for member in members:
                if current and member.line - current[-1].line > line_tolerance:
                    groups.append(current)
                    current = []
                current.append(member)
            if current:
                groups.append(current)
        else:
            groups = [members]

        for group in groups:
            tools = {f.tool for f in group}
            corroborated = len(tools) >= 2
            severity = min((f.severity for f in group), key=lambda s: _SEVERITY_ORDER.get(s, 4))
            line = min(f.line for f in group)
            node_id = f"N{len(clustered) + 1:03d}"
            node = Node(
                id=node_id,
                site=f"{path}:{line}",
                path=path,
                line=line,
                category=category,
                severity=severity,
                confidence="corroborated" if corroborated else "single-source",
                findings=sorted(group, key=lambda f: (f.tool, f.rule_id)),
            )
            graph.nodes.append(node)
            clustered.extend(group)
            if not corroborated and len(group) > 1:
                graph.notes.append(
                    f"{node_id} {node.site}: {len(group)} findings from one tool "
                    f"({', '.join(sorted(tools))}) were kept as a single finding, not counted as corroboration"
                )

    # --- Pass 2: evidence links --------------------------------------------
    # A finding mentioning another node's file is a cross-file relationship.
    # Compare basenames and full normalized paths; skip self-links.
    nodes_by_path: dict[str, list[Node]] = defaultdict(list)
    for node in graph.nodes:
        nodes_by_path[_clean_path(node.path)].append(node)
        nodes_by_path[PurePosixPath(_clean_path(node.path)).name].append(node)

    seen_edges: set[tuple[str, str, str]] = set()
    for node in graph.nodes:
        for finding in node.findings:
            haystack = f"{finding.message} {finding.evidence}".lower()
            for other in graph.nodes:
                if other.id == node.id:
                    continue
                candidates = {_clean_path(other.path), PurePosixPath(_clean_path(other.path)).name}
                hit = next((c for c in candidates if len(c) >= 3 and c.lower() in haystack), None)
                if not hit:
                    continue
                edge = Edge(node.id, other.id, "evidence-link", f"{finding.tool}:{finding.rule_id} mentions {hit}")
                key = (edge.src, edge.dst, edge.kind)
                if key not in seen_edges:
                    graph.edges.append(edge)
                    seen_edges.add(key)

    corroborated_count = sum(1 for n in graph.nodes if n.confidence == "corroborated")
    graph.notes.append(
        f"correlation: {len(findings)} finding(s) -> {len(graph.nodes)} site(s), "
        f"{corroborated_count} corroborated, {len(graph.edges)} evidence link(s)"
    )
    if graph.errors:
        graph.notes.append(f"{len(graph.errors)} SARIF file(s) failed to parse; see errors")
    return graph
