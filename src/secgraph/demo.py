"""Generate a deterministic SARIF corpus that demonstrates both mechanisms.

The demo is intentionally adversarial to the tool's own claim: it includes
(1) two tools flagging the exact same file:line+category -> corroboration,
(2) a Terraform finding whose message names a variables file -> evidence link,
(3) one single-source finding that must NOT be upgraded, and
(4) one malformed file that must surface as a visible error, not be skipped.
"""

from __future__ import annotations

import json
from pathlib import Path


def _sarif(tool: str, results: list[dict]) -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": tool, "version": "1.0.0"}},
                "results": results,
            }
        ],
    }


def _result(rule: str, level: str, path: str, line: int, message: str, category: str, snippet: str = "") -> dict:
    region: dict = {"startLine": line}
    if snippet:
        region["snippet"] = {"text": snippet}
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": region}}],
        "properties": {"category": category, "severity": level},
    }


def generate(root: str | Path) -> list[str]:
    """Write demo SARIF files into root and return their paths."""
    target = Path(root)
    target.mkdir(parents=True, exist_ok=True)

    tfguard = _sarif(
        "tfguard",
        [
            _result(
                "TFG001", "high", "main.tf", 12,
                "hardcoded DB password; value defined at variables.tf:8",
                "secret", 'password = "prod-secret-2026"',
            ),
            _result(
                "TFG060", "medium", "main.tf", 40,
                "VPC has no flow log attached", "iac", "resource aws_vpc root",
            ),
        ],
    )
    secretsweep = _sarif(
        "secretsweep",
        [
            _result(
                "SS001", "high", "main.tf", 12,
                "AWS secret key literal in Terraform resource", "secret",
                'password = "prod-secret-2026"',
            ),
            _result(
                "SS014", "high", "variables.tf", 8,
                "credential assigned in variables file", "secret",
                'default = "prod-secret-2026"',
            ),
        ],
    )
    civet = _sarif(
        "civet",
        [
            _result(
                "CIV023", "medium", ".github/workflows/ci.yml", 21,
                "pull_request_target checks out untrusted code", "execution",
                "on: pull_request_target",
            ),
        ],
    )
    paths: list[str] = []
    for name, document in (("tfguard.sarif", tfguard), ("secretsweep.sarif", secretsweep), ("civet.sarif", civet)):
        path = target / name
        path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        paths.append(str(path))
    broken = target / "broken.sarif"
    broken.write_text("{ this is not json", encoding="utf-8")
    paths.append(str(broken))
    return paths
