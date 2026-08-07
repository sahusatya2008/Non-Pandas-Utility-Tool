import json
import os

from secretscan.report import (
    format_console,
    render_html,
    summary,
    to_json,
    to_sarif,
    write_atomic,
)
from secretscan.rules import SecretMatch
from conftest import FAKE_GITHUB


def _match(file="a.py", line=3, secret=FAKE_GITHUB, severity="high",
           rule="github-classic", context='TOKEN = "********"'):
    return SecretMatch(
        file=file, line=line, column=9, rule_id="github-classic",
        rule_name=rule, severity=severity, secret=secret, context=context,
    )


def test_to_json_structure_masked_by_default():
    data = json.loads(to_json([_match()], scanned_files=10, scanned_path="."))
    assert data["tool"] == "secretscan"
    assert data["scanned_files"] == 10
    assert data["findings"][0]["secret"] != FAKE_GITHUB
    assert FAKE_GITHUB not in data["findings"][0]["secret"]
    assert data["summary"]["total"] == 1


def test_to_json_reveal():
    data = json.loads(to_json([_match()], reveal=True))
    assert data["findings"][0]["secret"] == FAKE_GITHUB


def test_to_json_valid_with_control_chars_in_filename():
    hostile = _match(file="a\x1b[31mred\x1b[0m.py")
    data = json.loads(to_json([hostile]))  # must remain valid JSON
    assert data["findings"][0]["file"] == "a\x1b[31mred\x1b[0m.py"


def test_to_sarif_structure_and_masked():
    doc = json.loads(to_sarif([_match()]))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "secretscan"
    res = run["results"][0]
    assert res["ruleId"] == "github-classic"
    assert res["level"] == "error"          # high severity
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.py"
    assert "partialFingerprints" in res
    assert FAKE_GITHUB not in json.dumps(doc)  # always masked


def test_to_sarif_severity_levels_and_rules():
    m_high = _match(file="h.py", severity="high")
    m_med = _match(file="m.py", severity="medium")
    m_low = _match(file="l.py", severity="low")
    doc = json.loads(to_sarif([m_high, m_med, m_low]))
    run = doc["runs"][0]
    by_file = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r
               for r in run["results"]}
    assert by_file["h.py"]["level"] == "error"
    assert by_file["m.py"]["level"] == "warning"
    assert by_file["l.py"]["level"] == "note"
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "7.8"


def test_summary_counts():
    s = summary([
        _match(file="a.py", severity="high"),
        _match(file="a.py", severity="high"),
        _match(file="b.py", severity="medium"),
    ])
    assert s["total"] == 3
    assert s["files"] == 2
    assert s["by_rule"]["github-classic"] == 3
    assert s["by_severity"]["high"] == 2
    assert s["by_severity"]["medium"] == 1


def test_html_escapes_hostile_names():
    hostile = '<script>alert(1)</script>'
    html = render_html([_match(file=hostile, context='x="<b>"')])
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "Data Lineage" not in html  # sanity
    assert "Secretscan Report" in html


def test_html_masks_by_default():
    html = render_html([_match()])
    assert FAKE_GITHUB not in html


def test_html_empty():
    html = render_html([])
    assert "No secrets found." in html


def test_format_console_summary_and_context():
    text = format_console([_match()])
    assert "1 finding(s) in 1 file(s)" in text
    assert FAKE_GITHUB not in text
    assert "a.py:3" in text


def test_format_console_reveal():
    text = format_console([_match()], reveal=True)
    assert FAKE_GITHUB in text


def test_format_console_strips_control_chars():
    hostile = _match(file="a\x1b]0;pwned\x07b.py",
                     rule="gh\x1b[31mpwned\x1b[0m",
                     context='x="\x1b[31mred\x1b[0m"')
    text = format_console([hostile], color=False)
    assert "\x1b" not in text
    assert "pwned" in text


def test_write_atomic_overwrites_and_cleans_tmp(tmp_path):
    out = tmp_path / "report.json"
    write_atomic('{"v": 1}', str(out))
    write_atomic('{"v": 2}', str(out))
    assert json.loads(out.read_text()) == {"v": 2}
    leftovers = [p for p in os.listdir(str(tmp_path)) if p.endswith(".tmp")]
    assert leftovers == []
