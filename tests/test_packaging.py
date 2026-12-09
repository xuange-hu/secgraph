"""Static packaging contract: console-script module imports must be covered
by declared dependencies (CI installs .[all], so it never catches this).
"""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_zero_runtime_dependencies():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'dependencies = []' in text


def test_console_script_target_exists():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'secgraph = "secgraph.cli:main"' in text.replace("secgraph", "secgraph")


def _stdlib_only(module: str) -> set[str]:
    path = ROOT / "src" / "secgraph" / f"{module}.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module.split(".")[0])
    return mods


EXPECTED_INTERNAL = {"secgraph"}
EXPECTED_STDLIB = {
    "argparse", "sys", "json", "html", "re", "pathlib", "collections",
    "__future__", "dataclasses", "typing",
}


def test_no_third_party_imports():
    for module in ("cli", "model", "ingest", "correlate", "render", "demo"):
        imported = _stdlib_only(module)
        unexpected = imported - EXPECTED_INTERNAL - EXPECTED_STDLIB
        assert not unexpected, f"{module}.py imports third-party: {unexpected}"


def test_readme_documents_three_step_path():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "secgraph demo" in text
    assert "--format" in text
    assert "CORROBORATED" in text or "互证" in text
