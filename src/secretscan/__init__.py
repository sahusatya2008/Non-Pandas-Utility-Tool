"""Secretscan — scan files and directories for leaked credentials.

Ships with pattern-based rules for common providers (GitHub, AWS, Stripe,
Google, Slack, SendGrid, JWT, private keys) plus a keyword-aware key-value
rule with an entropy heuristic for everything else. Secrets are masked in all
output unless ``--reveal`` is passed, so reports can be shared safely.
"""

from ._version import __version__
from .rules import Rule, SecretMatch, RULES
from .scanner import scan
from .report import (
    to_json,
    to_sarif,
    render_html,
    format_console,
    summary,
)

__all__ = [
    "__version__",
    "Rule",
    "SecretMatch",
    "RULES",
    "scan",
    "to_json",
    "to_sarif",
    "render_html",
    "format_console",
    "summary",
]
