"""Output rendering: console, JSON, and a self-contained HTML report.

Secrets are masked everywhere unless ``reveal=True`` is passed, so reports
are safe to share. All HTML is escaped; nothing is executed.
"""

from __future__ import annotations

import hashlib
import html as _html
import json
import re
from typing import Any, Dict, List, Optional, Sequence

from ._version import __version__
from .rules import RULES, SecretMatch, mask

_SEVERITY_COLOR = {"high": "31", "medium": "33", "low": "36"}  # ANSI codes

#: C0/C1 control chars (incl. ESC) are stripped from console output so a
#: hostile file name or context can never inject terminal escape sequences.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")


def _safe_text(text: Any) -> str:
    return _CONTROL_RE.sub("?", str(text))


def _severity_label(severity: str) -> str:
    return {"high": "HIGH", "medium": "MED", "low": "LOW"}.get(severity, "INFO")


def _match_dict(m: SecretMatch, reveal: bool) -> Dict[str, Any]:
    return {
        "file": m.file,
        "line": m.line,
        "column": m.column,
        "rule_id": m.rule_id,
        "rule": m.rule_name,
        "severity": m.severity,
        "secret": m.secret if reveal else m.masked(),
        "context": m.context,
    }


def summary(matches: Sequence[SecretMatch]) -> Dict[str, Any]:
    by_rule: Dict[str, int] = {}
    by_file: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    for m in matches:
        by_rule[m.rule_name] = by_rule.get(m.rule_name, 0) + 1
        by_file[m.file] = by_file.get(m.file, 0) + 1
        by_severity[m.severity] = by_severity.get(m.severity, 0) + 1
    return {
        "total": len(matches),
        "files": len(by_file),
        "by_rule": by_rule,
        "by_file": by_file,
        "by_severity": by_severity,
    }


def to_json(
    matches: Sequence[SecretMatch],
    *,
    reveal: bool = False,
    scanned_files: int = 0,
    scanned_path: Optional[str] = None,
) -> str:
    data: Dict[str, Any] = {
        "tool": "secretscan",
        "version": __version__,
        "scanned_path": scanned_path,
        "scanned_files": scanned_files,
        "summary": summary(matches),
        "findings": [_match_dict(m, reveal) for m in matches],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# SARIF 2.1.0 (GitHub code scanning) output
# ---------------------------------------------------------------------------

_INFORMATION_URI = "https://github.com/sahusatya2008/Non-Pandas-Utility-Tool"

#: SARIF ``level`` per severity.
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}

#: GitHub ``security-severity`` score (0.0–10.0) per severity.
_SARIF_SCORE = {"high": "7.8", "medium": "5.3", "low": "2.9"}

_RULE_BY_ID = {r.rule_id: r for r in RULES}


def _sha256(*parts: Any) -> str:
    digest = hashlib.sha256()
    for part in parts:
        digest.update(str(part).encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()


def to_sarif(
    matches: Sequence[SecretMatch],
    *,
    version: str = __version__,
    information_uri: str = _INFORMATION_URI,
) -> str:
    """Render matches as a SARIF 2.1.0 document for GitHub code scanning.

    Snippets are the masked context lines, so no secret material ever leaves
    the process in this format.
    """
    ordered = sorted(matches, key=lambda m: (m.file, m.line, m.column))
    rule_ids: List[str] = []
    for m in ordered:
        if m.rule_id not in rule_ids:
            rule_ids.append(m.rule_id)

    rules: List[Dict[str, Any]] = []
    rule_index: Dict[str, int] = {}
    for index, rid in enumerate(rule_ids):
        rule = _RULE_BY_ID.get(rid)
        name = rule.name if rule else rid
        severity = rule.severity if rule else "medium"
        rules.append({
            "id": rid,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {
                "text": "%s detected by secretscan." % name,
            },
            "defaultConfiguration": {
                "level": _SARIF_LEVEL.get(severity, "warning"),
            },
            "helpUri": information_uri,
            "properties": {
                "tags": ["security", "secrets"],
                "security-severity": _SARIF_SCORE.get(severity, "5.3"),
            },
        })
        rule_index[rid] = index

    results: List[Dict[str, Any]] = []
    for m in ordered:
        snippet = m.context[:200]
        results.append({
            "ruleId": m.rule_id,
            "ruleIndex": rule_index[m.rule_id],
            "level": _SARIF_LEVEL.get(m.severity, "warning"),
            "message": {"text": "%s detected" % (m.rule_name or m.rule_id)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": m.file},
                    "region": {
                        "startLine": m.line,
                        "startColumn": m.column,
                        "snippet": {"text": snippet},
                    },
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": _sha256(snippet),
                "secretscanFingerprint": _sha256(
                    m.rule_id, m.file, m.line, m.column
                ),
            },
        })

    data = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "secretscan",
                    "informationUri": information_uri,
                    "version": version,
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def format_console(
    matches: Sequence[SecretMatch],
    *,
    reveal: bool = False,
    quiet: bool = False,
    color: bool = True,
) -> str:
    lines: List[str] = []
    if not quiet:
        prev_file = None
        for m in matches:
            file = _safe_text(m.file)
            if file != prev_file:
                prev_file = file
                lines.append("")
                lines.append(file)
            code = _SEVERITY_COLOR.get(m.severity, "0")
            if color:
                sev = "\033[%sm%s\033[0m" % (code, _severity_label(m.severity))
            else:
                sev = _severity_label(m.severity)
            secret = _safe_text(m.secret if reveal else m.masked())
            lines.append(
                "  %s %-28s %s (%s:%d)"
                % (sev, _safe_text(m.rule_name), secret, file, m.line)
            )
            lines.append("        %s" % _safe_text(m.context))
    s = summary(matches)
    lines.append("")
    lines.append(
        "secretscan: %d finding(s) in %d file(s)" % (s["total"], s["files"])
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

_CSS = """
* { box-sizing: border-box; }
body { font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       margin: 0; background: #0f1115; color: #d5d8de; }
header { padding: 20px 28px; border-bottom: 1px solid #262b36; background: #15181f; }
header h1 { margin: 0 0 4px; font-size: 20px; }
header .meta { color: #8b93a3; font-size: 13px; }
main { padding: 16px 28px 60px; }
.stats { display: flex; gap: 14px; margin-bottom: 20px; flex-wrap: wrap; }
.stat { background: #15181f; border: 1px solid #262b36; border-radius: 10px;
        padding: 10px 18px; min-width: 120px; }
.stat b { display: block; font-size: 22px; }
.stat span { color: #8b93a3; font-size: 12px; text-transform: uppercase; }
input#filter { width: 320px; padding: 8px 12px; margin-bottom: 18px;
       border-radius: 8px; border: 1px solid #2c3340; background: #15181f;
       color: #e6e9ef; font-size: 14px; }
.file { background: #15181f; border: 1px solid #262b36; border-radius: 10px;
        margin-bottom: 20px; overflow: hidden; }
.file h2 { margin: 0; padding: 12px 16px; font-size: 15px;
           background: #1a1f29; border-bottom: 1px solid #262b36;
           font-family: ui-monospace, Menlo, monospace; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 11px; text-transform: uppercase;
     letter-spacing: .04em; color: #8b93a3; padding: 8px 16px;
     border-bottom: 1px solid #262b36; }
td { padding: 10px 16px; border-bottom: 1px solid #20242d; vertical-align: top;
     font-size: 13px; }
tr:last-child td { border-bottom: none; }
.sev { font-weight: 700; font-size: 11px; }
.sev.high { color: #f87171; }
.sev.medium { color: #fbbf24; }
.sev.low { color: #38bdf8; }
.rule { color: #7dd3fc; }
.lineno { color: #8b93a3; font-family: ui-monospace, Menlo, monospace; }
.ctx { font-family: ui-monospace, Menlo, monospace; font-size: 12px;
       color: #9aa3b4; }
.empty { color: #8b93a3; padding: 12px 16px; font-size: 13px; }
"""

_JS = """
var input = document.getElementById('filter');
if (input) {
  input.addEventListener('input', function () {
    var q = input.value.trim().toLowerCase();
    var rows = document.querySelectorAll('tbody tr');
    rows.forEach(function (tr) {
      tr.style.display = (!q || tr.getAttribute('data-search').indexOf(q) !== -1)
        ? '' : 'none';
    });
  });
}
"""


def _e(text: Any) -> str:
    return _html.escape(str(text))


def render_html(matches: Sequence[SecretMatch], *, reveal: bool = False) -> str:
    s = summary(matches)
    sections: List[str] = []
    if not matches:
        sections.append('<div class="empty">No secrets found.</div>')
    by_file: Dict[str, List[SecretMatch]] = {}
    for m in matches:
        by_file.setdefault(m.file, []).append(m)
    for filepath in sorted(by_file):
        rows: List[str] = []
        for m in by_file[filepath]:
            secret = _e(m.secret if reveal else m.masked())
            search = _e("%s %s %s" % (m.rule_name, m.severity, filepath)).lower()
            rows.append(
                "<tr data-search=\"%s\">"
                '<td class="sev %s">%s</td>'
                '<td class="rule">%s</td>'
                '<td class="lineno">%d</td>'
                "<td><code>%s</code></td>"
                '<td class="ctx">%s</td></tr>'
                % (search, m.severity, _e(m.severity.upper()), _e(m.rule_name),
                   m.line, secret, _e(m.context)),
            )
        sections.append(
            '<section class="file"><h2>%s</h2>'
            "<table><thead><tr>"
            "<th>Severity</th><th>Rule</th><th>Line</th><th>Secret</th>"
            "<th>Context</th></tr></thead><tbody>%s</tbody></table></section>"
            % (_e(filepath), "".join(rows)),
        )

    stats = (
        '<div class="stats">'
        '<div class="stat"><b>%d</b><span>findings</span></div>'
        '<div class="stat"><b>%d</b><span>files</span></div>'
        '<div class="stat"><b>%d</b><span>high</span></div>'
        '<div class="stat"><b>%d</b><span>medium</span></div>'
        '<div class="stat"><b>%d</b><span>low</span></div></div>'
        % (s["total"], s["files"],
           s["by_severity"].get("high", 0), s["by_severity"].get("medium", 0),
           s["by_severity"].get("low", 0)),
    )

    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<title>Secretscan Report</title>\n"
        "<style>%s</style>\n</head>\n<body>\n"
        "<header><h1>Secretscan Report</h1>"
        "<div class=\"meta\">secretscan %s · %s</div></header>\n"
        "<main>\n%s"
        '<input id="filter" type="text" placeholder="Filter findings..." autocomplete="off">\n'
        "%s\n</main>\n<script>%s</script>\n</body>\n</html>\n"
        % (_CSS, _e(__version__),
           "masked" if not reveal else "revealed",
           stats, "".join(sections), _JS)
    )


def write_atomic(text: str, path: str) -> None:
    import os
    import tempfile

    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".secretscan-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
