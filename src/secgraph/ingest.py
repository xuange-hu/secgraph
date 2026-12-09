"""SARIF 2.1.0 ingestion into normalized Finding objects.

Hand-rolled with the standard library only: pulling a SARIF SDK into a
zero-dependency tool chain would defeat the point. Only the fields the
tool family actually emits are read; unknown fields are ignored, but a
malformed document is never silently skipped -- it becomes a visible error.
"""

from __future__ import annotations

import json
from pathlib import Path

from secgraph.model import LEVEL_TO_SEVERITY, SEVERITIES, Finding

_CATEGORY_HINTS = (
    ("secret", "secret"),
    ("cred", "secret"),
    ("password", "secret"),
    ("token", "secret"),
    ("ssh", "transport"),
    ("shd", "transport"),
    ("iam", "identity"),
    ("permission", "identity"),
    ("role", "identity"),
    ("tls", "transport"),
    ("cert", "transport"),
    ("x509", "transport"),
    ("header", "transport"),
    ("inject", "injection"),
    ("sqli", "injection"),
    ("xss", "injection"),
    ("command", "injection"),
    ("container", "container"),
    ("docker", "container"),
    ("kube", "container"),
    ("terraform", "iac"),
    ("tfguard", "iac"),
    ("flow", "iac"),
    ("cron", "execution"),
    ("hook", "execution"),
    ("sudo", "identity"),
    ("ssh", "transport"),
)


def infer_category(rule_id: str, explicit: str = "") -> str:
    """Normalize a tool-specific rule id into a cross-tool category."""
    if explicit:
        return explicit.strip().lower()
    haystack = rule_id.lower()
    for needle, category in _CATEGORY_HINTS:
        if needle in haystack:
            return category
    return "other"


def _severity(result: dict, properties: dict) -> str:
    raw = properties.get("severity")
    if isinstance(raw, str) and raw.lower() in SEVERITIES:
        return raw.lower()
    level = result.get("level")
    return LEVEL_TO_SEVERITY.get(str(level).lower(), "medium")


def _locations(result: dict) -> tuple[str, int, str]:
    """Return (uri, startLine, snippet). Missing pieces degrade, never crash."""
    locations = result.get("locations") or []
    if not isinstance(locations, list) or not locations:
        return "<unknown>", 1, ""
    first = locations[0]
    if not isinstance(first, dict):
        return "<unknown>", 1, ""
    physical = first.get("physicalLocation")
    if not isinstance(physical, dict):
        return "<unknown>", 1, ""
    artifact = physical.get("artifactLocation")
    uri = "<unknown>"
    if isinstance(artifact, dict) and isinstance(artifact.get("uri"), str):
        uri = artifact["uri"]
    region = physical.get("region")
    line = 1
    snippet = ""
    if isinstance(region, dict):
        if isinstance(region.get("startLine"), int) and region["startLine"] > 0:
            line = region["startLine"]
        else:
            try:
                line = max(1, int(region["startLine"]))
            except (TypeError, ValueError, KeyError):
                line = 1
        snip = region.get("snippet")
        if isinstance(snip, dict) and isinstance(snip.get("text"), str):
            snippet = snip["text"]
    return uri, line, snippet


def parse_sarif(text: str, source: str) -> list[Finding]:
    """Parse one SARIF document. Raises ValueError with a readable reason."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{source}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{source}: top level is not an object")
    version = doc.get("version")
    if version and version != "2.1.0":
        raise ValueError(f"{source}: unsupported SARIF version {version!r} (expected 2.1.0)")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError(f"{source}: missing 'runs' array")
    findings: list[Finding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        tool = "unknown"
        driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
        if isinstance(driver, dict) and isinstance(driver.get("name"), str):
            tool = driver["name"]
        results = run.get("results") or []
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            properties = result.get("properties")
            if not isinstance(properties, dict):
                properties = {}
            rule_id = str(result.get("ruleId") or "UNKNOWN")
            message = result.get("message")
            text = ""
            if isinstance(message, dict) and isinstance(message.get("text"), str):
                text = message["text"]
            elif isinstance(message, str):
                text = message
            path, line, snippet = _locations(result)
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule_id,
                    severity=_severity(result, properties),
                    path=path,
                    line=line,
                    message=text,
                    category=infer_category(rule_id, str(properties.get("category") or "")),
                    source=source,
                    evidence=snippet,
                )
            )
    return findings


def load_sarif(path: str | Path) -> list[Finding]:
    """Read and parse a SARIF file. Encoding is explicit for Windows runners."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{p}: not UTF-8 encoded: {exc}") from exc
    except OSError as exc:
        raise ValueError(f"{p}: cannot read: {exc}") from exc
    return parse_sarif(text, str(p))
