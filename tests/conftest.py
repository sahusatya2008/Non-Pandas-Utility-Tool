from __future__ import annotations

import pytest

from secretscan.rules import RULES


def rule(rule_id):
    """Look up a rule by id instead of fragile list index."""
    return [r for r in RULES if r.rule_id == rule_id][0]


@pytest.fixture
def make_file(tmp_path):
    """Return a helper ``make_file(relpath, content)`` writing into tmp_path."""

    def _make(relpath, content):
        p = tmp_path / relpath
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    return _make


FAKE_GITHUB = "ghp_" + "A" * 40
FAKE_AWS_ID = "AKIA" + "B" * 16
FAKE_STRIPE = "sk_live_" + "c" * 32
FAKE_GOOGLE = "AIza" + "D" * 35
