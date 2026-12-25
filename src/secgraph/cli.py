"""Command line entry point for secgraph."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from secgraph import __version__
from secgraph.correlate import build_graph
from secgraph.demo import generate
from secgraph.model import SEVERITIES, Graph
from secgraph.render import render_dot, render_html, render_json, render_text

_RENDERERS = {
    "text": render_text,
    "json": render_json,
    "dot": render_dot,
    "html": render_html,
}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secgraph",
        description="Merge SARIF from many audit tools into one evidenced graph.",
    )
    parser.add_argument("--version", action="version", version=f"secgraph {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    merge = sub.add_parser("merge", help="merge and correlate SARIF files")
    merge.add_argument("sarif", nargs="+", help="SARIF 2.1.0 files")
    merge.add_argument("--format", choices=(*_RENDERERS,), default="text")
    merge.add_argument("--output", help="write to file instead of stdout")
    merge.add_argument("--min-severity", choices=SEVERITIES, default="info")
    merge.add_argument(
        "--only-corroborated",
        action="store_true",
        help="show only sites reported by two or more tools",
    )
    merge.add_argument(
        "--line-tolerance",
        type=int,
        default=0,
        help="bucket nearby lines into one site (0 = exact line only)",
    )
    merge.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default="none",
        help="exit 1 when a surviving node is at or above this severity",
    )

    demo = sub.add_parser("demo", help="generate a SARIF corpus and print the merged graph")
    demo.add_argument("--dir", default="secgraph-demo", help="directory for generated SARIF files")
    demo.add_argument("--format", choices=(*_RENDERERS,), default="text")
    demo.add_argument("--output", help="write to file instead of stdout")
    demo.add_argument("--min-severity", choices=SEVERITIES, default="info")
    demo.add_argument("--only-corroborated", action="store_true")
    return parser


def run(args: argparse.Namespace, stdout=None) -> int:
    """Execute a parsed command. Kept separate for in-process tests (no spawn)."""
    out = stdout or sys.stdout
    if args.command == "demo":
        paths = generate(args.dir)
        graph = build_graph(paths)
    else:
        graph = build_graph(args.sarif, line_tolerance=args.line_tolerance)
        if graph.errors and not graph.sources:
            for error in graph.errors:
                print(f"secgraph: {error}", file=sys.stderr)
            return 2

    renderer = _RENDERERS[args.format]
    rendered = renderer(graph, args.min_severity, args.only_corroborated)
    if getattr(args, "output", None):
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered, encoding="utf-8")
    else:
        out.write(rendered)
        out.write("\n")

    fail_on = getattr(args, "fail_on", "none")
    if fail_on != "none":
        floor = SEVERITIES.index(fail_on)
        nodes, _ = graph.select(args.min_severity, args.only_corroborated)
        if any(SEVERITIES.index(n.severity) <= floor for n in nodes):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
