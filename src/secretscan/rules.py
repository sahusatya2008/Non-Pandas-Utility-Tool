"""Detection rules and match model.

Every rule is either a *specific* provider pattern (exact token shapes) or the
*generic* key-value rule, which looks for assignments such as
``PASSWORD = "..."`` near a secret keyword and scores the value with a Shannon
entropy heuristic. Secrets are always stored in ``SecretMatch.secret`` and
masked at report time.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import List, Optional, Pattern

#: Lower-case values that are obviously placeholders, not real secrets.
_PLACEHOLDERS = {
    "changeme", "change-me", "replace_me", "replace-me", "your_token_here",
    "your_token", "your_password", "your_password_here", "your_api_key",
    "your-api-key", "your-secret", "your_secret", "secret", "password",
    "passwd", "token", "api_key", "api-key", "sample", "example", "xxxxx",
    "xxxx", "xxxxxxx", "xxxxxxxx", "null", "none", "true", "false", "todo",
    "n/a", "na", "default", "admin", "guest", "test", "testing", "demo",
}

#: Keywords that mark a line as a secret assignment (for the generic rule).
_KEYWORDS = (
    "password", "passwd", "pwd", "secret", "token", "api[_-]?key",
    "access[_-]?key", "client[_-]?secret", "private[_-]?key", "auth[_-]?token",
    "bearer", "authorization",
)

_ENTROPY_THRESHOLD = 4.3


def shannon_entropy(text: str) -> float:
    """Shannon entropy (bits/char) of *text* over its character frequencies."""
    if not text:
        return 0.0
    freq: dict = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in freq.values())


def mask(secret: str, keep: int = 4) -> str:
    """Return a display-safe version of *secret* (keeps first/last ``keep``)."""
    if len(secret) <= keep * 2:
        return "********"
    return "%s***%s" % (secret[:keep], secret[-keep:])


# ---------------------------------------------------------------------------
# Specific provider rules (name, description, compiled regex, severity).
# Each regex must capture the secret in group 1.
# ---------------------------------------------------------------------------

_SPECIFIC: List[tuple] = [
    ("github-classic", "GitHub personal access token",
     r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b", "high"),
    ("github-fine", "GitHub fine-grained token",
     r"\b(github_pat_[A-Za-z0-9_]{22,})\b", "high"),
    ("aws-access-key", "AWS access key ID",
     r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", "high"),
    ("aws-secret", "AWS secret access key",
     r"(?i)\baws_secret_access_key\b[^=:=]{0,20}[=:]\s*[\"']?([A-Za-z0-9/+=]{40})", "high"),
    ("aws-access-env", "AWS access key ID assignment",
     r"(?i)\baws_access_key_id\b[^=:=]{0,20}[=:]\s*[\"']?([A-Za-z0-9/+=]{16,40})", "medium"),
    ("slack", "Slack token",
     r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b", "high"),
    ("stripe-live", "Stripe live secret key",
     r"\b(sk_live_[0-9a-zA-Z]{20,})\b", "high"),
    ("stripe-pk-live", "Stripe live publishable key",
     r"\b(pk_live_[0-9a-zA-Z]{20,})\b", "medium"),
    ("stripe-test", "Stripe test key",
     r"\b(sk_test_[0-9a-zA-Z]{20,})\b", "medium"),
    ("google-api", "Google API key",
     r"\b(AIza[0-9A-Za-z_\-]{35})\b", "high"),
    ("sendgrid", "SendGrid API key",
     r"\b(SG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,})\b", "high"),
    ("jwt", "JWT (JSON Web Token)",
     r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", "high"),
    ("private-key", "Private key block",
     r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)", "high"),
    ("npm-token", "npm access token",
     r"\b(npm_[A-Za-z0-9]{36,})\b", "high"),
    ("pypi-token", "PyPI upload token",
     r"\b(pypi-[A-Za-z0-9_-]{40,})\b", "high"),
]

#: Generic key-value assignment pattern. The value is group 3; group 2 is the
#: surrounding quote (empty when unquoted), enforced with a backreference so
#: only properly matched quotes match.
_GENERIC_PATTERN = re.compile(
    r"(?i)(?<![\w])("
    + "|".join(_KEYWORDS)
    + r")(?![\w])\s*[:=]\s*([\"']?)([A-Za-z0-9_\-./+=]{8,})\2\s*(?:[#;].*)?$",
)

#: Unquoted ``foo.bar.baz`` — a member expression (``os.environ.X``), not a
#: literal secret. Only applied to unquoted values.
_MEMBER_REF = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")


@dataclass
class Rule:
    """A detection rule."""

    rule_id: str
    name: str
    pattern: str
    severity: str
    is_generic: bool = False


@dataclass
class SecretMatch:
    """A single detected secret occurrence."""

    file: str
    line: int
    column: int
    rule_id: str
    rule_name: str
    severity: str
    secret: str
    context: str

    def masked(self) -> str:
        return mask(self.secret)


def build_rules() -> List[Rule]:
    rules: List[Rule] = []
    for rid, name, pattern, severity in _SPECIFIC:
        rules.append(Rule(rid, name, pattern, severity))
    rules.append(
        Rule("key-value", "Secret key-value assignment", "", "medium",
             is_generic=True)
    )
    return rules


#: Rules with compiled regexes, ready to scan.
RULES = build_rules()


def compile_rule(rule: Rule) -> Optional[Pattern]:
    if rule.is_generic:
        return _GENERIC_PATTERN
    try:
        return re.compile(rule.pattern)
    except re.error:  # pragma: no cover - defensive
        return None


def _severity_for_value(value: str) -> str:
    if shannon_entropy(value) >= _ENTROPY_THRESHOLD:
        return "high"
    return "medium"


def match_line(line: str, rule: Rule) -> List[SecretMatch]:
    """Return matches of *rule* within a single source *line*.

    ``file`` is left empty; the scanner fills it in.
    """
    compiled = compile_rule(rule)
    if compiled is None:  # pragma: no cover
        return []
    out: List[SecretMatch] = []
    if rule.is_generic:
        for m in compiled.finditer(line):
            quote, value = m.group(2), m.group(3)
            if value.lower() in _PLACEHOLDERS:
                continue
            if value.lower().startswith("http"):
                continue
            if not quote and _MEMBER_REF.match(value):
                continue
            severity = _severity_for_value(value)
            out.append(SecretMatch(
                file="", line=0, column=m.start(3) + 1, rule_id=rule.rule_id,
                rule_name=rule.name, severity=severity, secret=value,
                context="",
            ))
        return out
    for m in compiled.finditer(line):
        secret = m.group(1)
        out.append(SecretMatch(
            file="", line=0, column=m.start(1) + 1, rule_id=rule.rule_id,
            rule_name=rule.name, severity=rule.severity, secret=secret,
            context="",
        ))
    return out
