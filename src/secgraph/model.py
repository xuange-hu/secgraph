"""Core data model for secgraph.

Every node keeps the exact findings it was built from, including the SARIF
file and rule id that produced it. A graph you cannot trace back to its
source findings is a graph you will switch off -- so provenance is carried
on every object rather than reconstructed at render time.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # 0 = critical

LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "info",
}


@dataclass(frozen=True)
class Finding:
    """One normalized SARIF result, with provenance intact."""

    tool: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    category: str
    source: str
    evidence: str = ""

    @property
    def site(self) -> str:
        return f"{self.path}:{self.line}"

    @property
    def rank(self) -> int:
        return _RANK.get(self.severity, 4)

    def as_dict(self) -> dict[str, object]:
        return {
            "tool": self.tool,
            "rule": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "category": self.category,
            "source": self.source,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class Edge:
    """A directed, evidenced relationship between two node ids.

    kind is one of:
      corroborates  -- two tools flagged the same site+category
      evidence-link -- one finding's message/evidence names the other's path
    """

    src: str
    dst: str
    kind: str
    why: str

    def as_dict(self) -> dict[str, object]:
        return {"src": self.src, "dst": self.dst, "kind": self.kind, "why": self.why}


@dataclass
class Node:
    """A site-level cluster of one or more findings of the same category."""

    id: str
    site: str
    path: str
    line: int
    category: str
    severity: str
    confidence: str  # corroborated | single-source
    findings: list[Finding] = field(default_factory=list)

    @property
    def tools(self) -> list[str]:
        return sorted({f.tool for f in self.findings})

    @property
    def rank(self) -> int:
        return min(f.rank for f in self.findings)

    def as_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "site": self.site,
            "path": self.path,
            "line": self.line,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "tools": self.tools,
            "findings": [f.as_dict() for f in self.findings],
        }


@dataclass
class Graph:
    """The merged, correlated result. All renderers consume this one object."""

    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)   # visible suppressions
    errors: list[str] = field(default_factory=list)  # visible parse failures
    sources: list[str] = field(default_factory=list)
    finding_count: int = 0

    def select(
        self, min_severity: str = "info", only_corroborated: bool = False
    ) -> tuple[list[Node], list[Edge]]:
        """Single selection function shared by every output format.

        Keeping selection here is what makes text and JSON agree: neither
        renderer is allowed to apply its own filtering rules.
        """
        floor = _RANK.get(min_severity, 4)
        kept = [
            n
            for n in self.nodes
            if n.rank <= floor and (not only_corroborated or n.confidence == "corroborated")
        ]
        ids = {n.id for n in kept}
        edges = [e for e in self.edges if e.src in ids and e.dst in ids]
        return kept, edges

    def as_dict(self, min_severity: str = "info", only_corroborated: bool = False) -> dict[str, object]:
        nodes, edges = self.select(min_severity, only_corroborated)
        total = len(self.nodes)
        return {
            "schema": "secgraph/1",
            "sources": self.sources,
            "finding_count": self.finding_count,
            "node_count": len(nodes),
            "suppressed": total - len(nodes),
            "nodes": [n.as_dict() for n in nodes],
            "edges": [e.as_dict() for e in edges],
            "notes": self.notes,
            "errors": self.errors,
        }
