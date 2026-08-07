import json
import os

import pytest

from secretscan.cli import main
from conftest import FAKE_GITHUB, FAKE_STRIPE


def test_clean_exit_zero(tmp_path, make_file):
    make_file("ok.py", "x = 1\n")
    assert main([str(tmp_path)]) == 0


def test_findings_exit_one(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    assert main([str(tmp_path)]) == 1


def test_exit_zero_flag(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    assert main([str(tmp_path), "--exit-zero"]) == 0


def test_missing_path_exit_two():
    assert main(["/no/such/path/here"]) == 2


def test_json_report(tmp_path, make_file, capsys):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    out = tmp_path / "report.json"
    assert main([str(tmp_path), "--json", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["findings"][0]["file"] == "bad.py"
    assert data["findings"][0]["secret"] != FAKE_GITHUB
    assert "JSON report written" in capsys.readouterr().out


def test_html_report(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    out = tmp_path / "report.html"
    assert main([str(tmp_path), "--html", str(out)]) == 1
    html = out.read_text()
    assert "Secretscan Report" in html
    assert FAKE_GITHUB not in html


def test_sarif_report(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    out = tmp_path / "report.sarif"
    assert main([str(tmp_path), "--sarif", str(out)]) == 1
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "secretscan"
    res = doc["runs"][0]["results"]
    assert len(res) == 1
    assert res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "bad.py"


def test_severity_filter(tmp_path, make_file):
    make_file("a.py", 'x = "%s"' % FAKE_GITHUB)          # high
    make_file("b.py", 'x = "%s"' % FAKE_STRIPE)          # high (stripe-live)
    # medium severity: a stripe test key
    make_file("c.py", 'x = "sk_test_%s"' % ("e" * 32))
    assert main([str(tmp_path), "--severity", "high"]) == 1
    assert main([str(tmp_path), "--severity", "high", "--json",
                 str(tmp_path / "h.json")]) == 1
    high = json.loads((tmp_path / "h.json").read_text())
    assert len(high["findings"]) == 2  # only the high ones
    assert all(f["severity"] == "high" for f in high["findings"])


def test_ignore_flag(tmp_path, make_file):
    make_file("secret.env", 'x = "%s"' % FAKE_GITHUB)
    make_file("keep.py", 'x = "%s"' % FAKE_GITHUB)
    assert main([str(tmp_path), "--ignore", "*.env"]) == 1
    assert main([str(tmp_path), "--ignore", "*.env", "--ignore", "*.py"]) == 0


def test_version():
    with pytest.raises(SystemExit):
        main(["--version"])


def test_reveal_flag(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    out = tmp_path / "r.json"
    main([str(tmp_path), "--json", str(out), "--reveal"])
    data = json.loads(out.read_text())
    assert data["findings"][0]["secret"] == FAKE_GITHUB


def test_max_size_must_be_positive(tmp_path, make_file):
    make_file("a.py", "x = 1\n")
    assert main([str(tmp_path), "--max-size", "0"]) == 2
    assert main([str(tmp_path), "--max-size", "-5"]) == 2


def test_report_write_error_exit_two(tmp_path, make_file):
    make_file("bad.py", 'x = "%s"' % FAKE_GITHUB)
    assert main([str(tmp_path), "--json", str(tmp_path)]) == 2
    assert main([str(tmp_path), "--html", str(tmp_path)]) == 2
    assert main([str(tmp_path), "--sarif", str(tmp_path)]) == 2
