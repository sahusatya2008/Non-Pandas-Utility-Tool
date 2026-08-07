# secretscan

Scan files and directories for leaked secrets and credentials.

`secretscan` looks for high-signal token shapes (GitHub, AWS, Stripe, Google,
Slack, SendGrid, JWT, npm, PyPI, private key blocks) and uses a
keyword-aware key-value rule with a Shannon-entropy heuristic to catch
passwords and API keys in `KEY = value` assignments.

Secrets are **masked in every output format by default** (`ghp_***AAAA`)
unless `--reveal` is passed, so reports can be shared safely.

## Install

```sh
pip install -e .
# or
uv pip install -e .
```

Requires Python 3.9+.

## Usage

```sh
secretscan PATH [PATH...] [options]
```

Exit codes: `0` = clean, `1` = findings, `2` = usage error.

### Options

| Flag | Description |
| --- | --- |
| `--json OUT` | Write a JSON report to `OUT` |
| `--html OUT` | Write a self-contained HTML report to `OUT` |
| `--ignore GLOB` | Additional ignore glob (repeatable) |
| `--no-default-ignores` | Skip the built-in ignore list |
| `--max-size BYTES` | Skip files larger than `BYTES` (default 5 MiB) |
| `--severity LEVEL` | Only report findings at/above `low`, `medium`, or `high` |
| `--exit-zero` | Exit `0` even when findings are present |
| `--reveal` | Include full secrets in output (default: masked) |
| `--quiet` / `-q` | Only print the summary line |
| `--no-color` | Disable ANSI colors |
| `--version` | Print version and exit |

### Example

```sh
secretscan . --ignore '*.lock' --json report.json --html report.html
```

## Safety

- Secrets are masked by default; `--reveal` is opt-in.
- All HTML output is HTML-escaped; user-controlled text is never executed.
- Console output strips terminal control characters.
- Writes are atomic (temp file + `os.replace`) with no leftover temp files.

## Development

```sh
python -m pytest
```
