from secretscan.rules import RULES, match_line, mask, shannon_entropy
from conftest import rule

FAKE_GITHUB = "ghp_" + "A" * 40


def test_github_classic():
    line = 'token = "%s"' % FAKE_GITHUB
    m = match_line(line, rule("github-classic"))
    assert len(m) == 1
    assert m[0].rule_id == "github-classic"
    assert m[0].severity == "high"
    assert m[0].secret == FAKE_GITHUB


def test_github_fine_grained():
    tok = "github_pat_" + "aBcDeFgH" * 3
    m = match_line(tok, rule("github-fine"))
    assert m and m[0].rule_id == "github-fine"


def test_aws_access_key():
    aws_id = "AKIA" + "ABCDEFGHIJKLMNOP"
    m = match_line("aws_access_key_id=" + aws_id, rule("aws-access-key"))
    assert m and m[0].rule_id == "aws-access-key"
    assert m[0].secret == aws_id


def test_aws_secret_key():
    secret = "abcdefghijklmnopqrstuvwxyz" + "0123456789" + "/+AB"
    line = "AWS_SECRET_ACCESS_KEY = %s" % secret
    m = match_line(line, rule("aws-secret"))
    assert m and m[0].rule_id == "aws-secret"
    assert m[0].secret == secret


def test_stripe_live():
    tok = "sk_live_" + "a" * 32
    m = match_line(tok, rule("stripe-live"))
    assert m and m[0].rule_id == "stripe-live"


def test_google_api():
    tok = "AIza" + "x" * 35
    m = match_line(tok, rule("google-api"))
    assert m and m[0].rule_id == "google-api"


def test_jwt():
    tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    m = match_line("Bearer %s" % tok, rule("jwt"))
    assert m and m[0].rule_id == "jwt"


def test_private_key_block():
    line = "-----BEGIN RSA PRIVATE KEY-----"
    m = match_line(line, rule("private-key"))
    assert m and m[0].rule_id == "private-key"


def test_all_rules_unique_ids():
    ids = [r.rule_id for r in RULES]
    assert len(ids) == len(set(ids))


# -- generic key-value rule -------------------------------------------------


def _generic(value):
    rule = [r for r in RULES if r.is_generic][0]
    return match_line('password = "%s"' % value, rule)


def _generic_raw(line):
    rule = [r for r in RULES if r.is_generic][0]
    return match_line(line, rule)


def test_generic_captures_value():
    m = _generic("CorrectHorseBattery99")
    assert len(m) == 1
    assert m[0].secret == "CorrectHorseBattery99"


def test_generic_ignores_placeholder():
    assert _generic("changeme") == []
    assert _generic("your_password_here") == []
    assert _generic("xxxx") == []


def test_generic_entropy_raises_severity():
    m = _generic("8f3aZq9wXk2vBm4nQpLt7Ry5U")
    assert m[0].severity == "high"
    m2 = _generic("mydogname123")
    assert m2[0].severity == "medium"


def test_generic_ignores_urls():
    assert _generic("https://example.com/x") == []


def test_generic_skips_member_expression():
    assert _generic_raw("password = process.env.PASSWORD") == []
    assert _generic_raw("token = os.environ.TOKEN") == []


def test_generic_keeps_unquoted_high_entropy():
    m = _generic_raw("password = 8f3aZq9wXk2vBm4nQpLt7Ry5U")
    assert len(m) == 1
    assert m[0].secret == "8f3aZq9wXk2vBm4nQpLt7Ry5U"


def test_generic_requires_closing_quote():
    assert _generic_raw('password = "abc12345') == []
    assert _generic_raw("password = 'abc12345") == []


def test_shannon_entropy():
    assert shannon_entropy("aaaaaa") < shannon_entropy("aZb9xQ")


def test_mask():
    assert mask("ghp_" + "A" * 40) == "ghp_" + "***" + "A" * 4
    assert mask("short") == "********"
