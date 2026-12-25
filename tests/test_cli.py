"""CLI tests are in-process: no spawn, capture stdout by injection."""

from __future__ import annotations

import io
import json

import pytest

from secgraph.cli import main, run
from secgraph.demo import generate


def _args(argv):
    from secgraph.cli import _parser

    return _parser().parse_args(argv)


def test_help_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "secgraph 0.1.0" in capsys.readouterr().out


def test_merge_text_json_agree(tmp_path):
    paths = generate(tmp_path / "demo")
    buf_text = io.StringIO()
    rc_text = run(_args(["merge", *paths, "--format", "text"]), stdout=buf_text)
    buf_json = io.StringIO()
    rc_json = run(_args(["merge", *paths, "--format", "json"]), stdout=buf_json)
    assert rc_text == rc_json == 0
    data = json.loads(buf_json.getvalue())
    assert "CORROBORATED" in buf_text.getvalue()
    assert data["node_count"] > 0


def test_merge_dot_and_html(tmp_path):
    paths = generate(tmp_path / "demo")
    buf = io.StringIO()
    assert run(_args(["merge", *paths, "--format", "dot"]), stdout=buf) == 0
    assert "digraph secgraph" in buf.getvalue()
    buf = io.StringIO()
    assert run(_args(["merge", *paths, "--format", "html"]), stdout=buf) == 0
    assert "<!DOCTYPE html>" in buf.getvalue()
    assert "<svg" in buf.getvalue()
    assert "http" not in buf.getvalue().replace("http://www.w3.org/2000/svg", "")


def test_fail_on_high_returns_one(tmp_path):
    paths = generate(tmp_path / "demo")
    assert run(_args(["merge", *paths, "--fail-on", "high"]), stdout=io.StringIO()) == 1
    assert run(_args(["merge", *paths, "--fail-on", "none"]), stdout=io.StringIO()) == 0


def test_fail_on_critical_returns_zero(tmp_path):
    paths = generate(tmp_path / "demo")
    assert run(_args(["merge", *paths, "--fail-on", "critical"]), stdout=io.StringIO()) == 0


def test_only_corroborated_filters(tmp_path):
    paths = generate(tmp_path / "demo")
    all_payload = json.loads(
        (lambda b: (run(_args(["merge", *paths, "--format", "json"]), stdout=b), b.getvalue())[1])(io.StringIO())
    )
    corr_payload = json.loads(
        (lambda b: (run(_args(["merge", *paths, "--format", "json", "--only-corroborated"]), stdout=b), b.getvalue())[1])(io.StringIO())
    )
    assert corr_payload["node_count"] < all_payload["node_count"]
    assert all(n["confidence"] == "corroborated" for n in corr_payload["nodes"])


def test_output_file_utf8(tmp_path):
    paths = generate(tmp_path / "demo")
    out = tmp_path / "report.json"
    assert run(_args(["merge", *paths, "--format", "json", "--output", str(out)]), stdout=io.StringIO()) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["schema"] == "secgraph/1"


def test_demo_command(tmp_path):
    buf = io.StringIO()
    assert run(_args(["demo", "--dir", str(tmp_path / "d")]), stdout=buf) == 0
    assert "secgraph: cross-tool evidence graph" in buf.getvalue()


def test_merge_all_unreadable_inputs_exits_two(tmp_path):
    rc = run(_args(["merge", str(tmp_path / "missing.sarif")]), stdout=io.StringIO())
    assert rc == 2
