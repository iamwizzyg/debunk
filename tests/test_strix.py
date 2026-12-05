"""Strix drafts. Report shapes follow what Strix 1.7.1's report writer saves."""

import json

import pytest

from debunk.adapters.base import AdapterError, registry
from debunk.adapters.strix import StrixAdapter
from debunk.checkers.base import Verdict
from debunk.classifier import classify_run
from debunk.cli import main
from debunk.engine import Engine
from debunk.schema import load_file, parse_document


def report(number=1, **fields):
    base = {
        "id": f"vuln-{number:04d}",
        "title": "Reflected XSS in q",
        "severity": "high",
        "timestamp": "2026-12-04 22:13:39 UTC",
        "target": "https://shop.example",
        "endpoint": "/search",
        "method": "GET",
        "cwe": "CWE-79",
        "poc_script_code": "GET /search?q=<script>secret-poc</script>",
        "finding_class": "dynamic",
    }
    base.update(fields)
    return {k: v for k, v in base.items() if v is not None}


def make_run(tmp_path, reports):
    run = tmp_path / "run"
    run.mkdir()
    (run / "vulnerabilities.json").write_text(json.dumps(reports))
    return str(run)


def draft(tmp_path, *reports):
    return StrixAdapter().draft(make_run(tmp_path, list(reports)))


def test_adapter_is_registered():
    assert isinstance(registry.get("strix"), StrixAdapter)


def test_draft_fills_what_the_report_states_and_no_more(tmp_path):
    result = draft(tmp_path, report())
    (entry,) = result.document["findings"]
    assert entry["class"] == "xss_reflected"
    assert entry["target"] == "https://shop.example/search"
    assert entry["parameter"] == entry["payload"] == ""
    assert "request" not in entry
    assert "secret-poc" not in json.dumps(result.document)
    assert not parse_document(result.document).errors


@pytest.mark.parametrize(
    ("cwe", "vuln_class"),
    [
        ("CWE-89", "sqli_boolean"),
        ("CWE-601", "open_redirect"),
        ("CWE-639", "idor"),
        ("CWE-306", "auth_bypass"),
        ("CWE-538", "file_exposure"),
    ],
)
def test_cwe_picks_the_check(tmp_path, cwe, vuln_class):
    assert draft(tmp_path, report(cwe=cwe)).added[0][1] == vuln_class


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"cwe": None}, "no CWE"),
        ({"cwe": "CWE-200"}, "matches no debunk check"),
        ({"method": "POST"}, "only sends GET"),
        ({"finding_class": "dependency"}, "dependency"),
        ({"target": "/workspace/app"}, "not a web address"),
        ({"target": "shop.example"}, "not a web address"),
        ({"target": "https://github.com/a/b"}, "code repository"),
        ({"endpoint": "https://other.example/x"}, "different server"),
        ({"endpoint": "/users/{id}"}, "placeholder"),
        ({"endpoint": "/users/:id"}, "placeholder"),
        ({"endpoint": "the search page"}, "not a plain address"),
        ({"cwe": "CWE-538", "endpoint": None}, "no path"),
    ],
)
def test_unconvertible_reports_are_listed_with_why(tmp_path, fields, reason):
    result = draft(tmp_path, report(**fields))
    assert not result.added
    assert result.skipped[0][0] == "vuln-0001"
    assert reason in result.skipped[0][1]


@pytest.mark.parametrize(
    "endpoint", ["//other.example/x", "GET /x", "x", "https://shop.example/x"]
)
def test_endpoint_never_leaves_the_target(tmp_path, endpoint):
    url = draft(tmp_path, report(endpoint=endpoint)).added[0][2]
    assert url.startswith("https://shop.example/")


def test_bad_entries_do_not_stop_the_rest(tmp_path):
    result = draft(tmp_path, "junk", report(2), report(2))
    assert [a[0] for a in result.added] == ["vuln-0002"]
    assert [s[0] for s in result.skipped] == ["report-1", "vuln-0002"]


def test_unfinished_draft_is_never_unconfirmed(tmp_path):
    """Run as written, an entry still needing input must not look disproved."""
    reports = [
        report(n, cwe=cwe)
        for n, cwe in enumerate(
            ("CWE-79", "CWE-89", "CWE-601", "CWE-639", "CWE-306"), start=1
        )
    ]
    findings = parse_document(draft(tmp_path, *reports).document).findings

    class NoNetwork(Engine):
        def request(self, *args, **kwargs):
            raise AssertionError("an unfinished entry sent a request")

    run = classify_run(findings, NoNetwork())
    assert [f.verdict for f in run.findings] == [Verdict.ERROR] * 5


@pytest.mark.parametrize(
    ("content", "message"),
    [(None, "was not found"), ("{", "not valid JSON"), ("{}", "not a list")],
)
def test_bad_run_directory(tmp_path, content, message):
    if content is not None:
        (tmp_path / "vulnerabilities.json").write_text(content)
    with pytest.raises(AdapterError, match=message):
        StrixAdapter().draft(str(tmp_path))


def test_command_writes_a_draft_and_never_overwrites(tmp_path, capsys):
    run = make_run(tmp_path, [report(title="x\x1b[2J"), report(2, cwe=None)])
    out = tmp_path / "findings.json"
    args = [run, "--format", "strix", "--draft", str(out)]
    assert main(args) == 0
    printed = capsys.readouterr().out
    assert "Nothing was sent" in printed
    assert "vuln-0002  no CWE stated" in printed
    assert "\x1b" not in printed
    assert len(load_file(str(out)).findings) == 1
    before = out.read_text()
    assert main(args) == 3
    assert out.read_text() == before


def test_command_without_draft_explains_itself(tmp_path, capsys):
    assert main([make_run(tmp_path, [report()]), "--format", "strix"]) == 3
    assert "--draft" in capsys.readouterr().err


def test_draft_needs_the_strix_format(tmp_path, capsys):
    assert main([str(tmp_path), "--draft", str(tmp_path / "o.json")]) == 3
    assert "--format strix" in capsys.readouterr().err
