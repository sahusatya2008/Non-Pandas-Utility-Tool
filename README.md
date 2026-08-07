# Non-Pandas-Utility-Tool

## secretscan — Standalone Secrets & Credential Scanner

> **A proprietary security utility. This project properly and exclusively
> belongs to Satya Narayan Sahu.** See
> [License & Prohibition](#x--license--prohibition-). Unauthorized copying,
> reproduction, or commercial use without written permission is strictly
> prohibited.

`secretscan` is a dependency-free, standalone command-line utility that scans
files and directories for leaked secrets and credentials. It pairs 15
high-signal **provider token patterns** (GitHub, AWS, Stripe, Google, Slack,
SendGrid, JWT, npm, PyPI, private keys) with a **keyword-aware key-value rule**
scored by a **Shannon-entropy heuristic**, so it catches both known token
shapes and ad-hoc `KEY = value` credential assignments — without any
third-party runtime dependencies.

Secrets are **masked in every output format by default** and only revealed on
an explicit `--reveal` opt-in, so reports can be committed, shared, and archived
safely.

---

## Table of Contents

- [I. Overview & Feature Set](#i--overview--feature-set)
- [II. Theory](#ii--theory)
  - [Secret Classification](#secret-classification)
  - [Pattern Matching & Finite Automata](#pattern-matching--finite-automata)
  - [Shannon Entropy](#shannon-entropy)
  - [Entropy Threshold & Severity](#entropy-threshold--severity)
  - [Key–Value Heuristic](#keyvalue-heuristic)
  - [Binary Detection](#binary-detection)
  - [Redaction & Masking](#redaction--masking)
- [III. Architecture & Diagrams](#iii--architecture--diagrams)
- [IV. Rule System](#iv--rule-system)
- [V. Applications](#v--applications)
- [VI. Installation & Usage](#vi--installation--usage)
- [VII. Security Design](#vii--security-design)
- [VIII. Testing & Verification](#viii--testing--verification)
- [IX. Thesis](#ix--thesis)
- [X. License & Prohibition](#x--license--prohibition-)

---

## I. Overview & Feature Set

| Feature | Detail |
| --- | --- |
| **Engine** | Regex automata for known tokens + entropy-scored key–value heuristic |
| **Specific rules** | 15 provider patterns |
| **Generic rule** | 1 keyword-aware, entropy-scored rule |
| **Runtime dependencies** | **Zero** (Python ≥ 3.9 standard library only) |
| **Output formats** | Console (ANSI/plain), JSON, SARIF 2.1.0, self-contained HTML |
| **Redaction** | Masked by default; `--reveal` to opt in |
| **Hardening** | HTML escaping, terminal-control sanitization, atomic writes, FIFO/device skip |
| **Exit codes** | `0` clean · `1` findings · `2` usage error |
| **Test coverage** | 56 passing unit/integration tests |

### Key capabilities

- **Recursive directory scanning** with built-in ignore lists (`.git`,
  `node_modules`, `__pycache__`, binaries, archives, build artifacts, …).
- **Single-file or directory targets**, multiple paths, repeatable `--ignore`
  globs.
- **Severity filtering** (`--severity high|medium|low`) for CI gating.
- **Duplicate suppression** — when a specific provider rule matches a secret,
  the generic rule does not re-report the same secret on the same line.
- **Context snippets** with every occurrence of the secret masked, so reports
  never echo raw material into context.
- **Deterministic output** — findings are sorted by `(file, line, column)`.

---

## II. Theory

### Secret Classification

A *secret* is a high-entropy string that grants access to a system, account, or
data (a password, API token, access key, private key, or session credential).
Leaked secrets are the dominant initial-access vector in software supply-chain
attacks.

`secretscan` recognises two classes of secrets:

1. **Known-shape secrets** — tokens whose format is dictated by their issuer
   (e.g. GitHub `ghp_…`, AWS `AKIA…`, Stripe `sk_live_…`). These are caught by
   the 15 *specific* rules.
2. **Arbitrary-value secrets** — credentials assigned to secret-like keys
   (`PASSWORD = …`, `api_key: …`) whose value format is not fixed. These are
   caught by the *generic* rule using a keyword filter plus an entropy score.

### Pattern Matching & Finite Automata

Every specific rule is a deterministic regular expression. A regular expression
is equivalent to a finite automaton that reads the input one symbol at a time
and transitions between states; a match is an accepting path. Because the
engine compiles each pattern once at import time (`re.compile`) and then runs
it **line by line**, scanning is linear in the size of each file:

> T(n) = O(n) per file, where n is the number of characters,
> since every line is scanned once by each of the 15 compiled automata.

Each specific regex is built with **boundary anchors** (`\b`, `(?<![\w])`,
`(?![\w])`) and **mandatory fixed prefixes** (`ghp_`, `sk_live_`, `AIza`, …) to
minimise false positives. The secret is captured in a dedicated group, and its
reported column is its exact 1-based position.

### Shannon Entropy

Entropy measures the *unpredictability* of a string: how many bits of
information each character carries on average. For a string with character
frequencies `p₁, p₂, …, pₖ`, the Shannon entropy is

```
            k
H(X) = − ∑   pᵢ · log₂(pᵢ)
          i=1
```

where `pᵢ = nᵢ / N`, `nᵢ` is the number of occurrences of character `i`, and
`N` is the string length. High-entropy strings (diverse character sets, few
repetitions) are characteristic of machine-generated secrets; low-entropy
strings (English words, repeated characters) are characteristic of
placeholders and prose.

`secretscan` implements this directly as `shannon_entropy()` in `rules.py`.

### Entropy Threshold & Severity

For **unquoted or quoted values captured by the generic rule**, severity is
derived from a single decision boundary:

```
              H(X) ≥ 4.30  →  severity = HIGH
              H(X) <  4.30  →  severity = MEDIUM
```

This threshold (4.3 bits/char) is the de-facto heuristic used by the
`truffleHog`-family of scanners: above it, a value is unlikely to be natural
language.

Measured on example inputs (computed by the tool itself):

| Value | Entropy (bits/char) | Severity |
| --- | --- | --- |
| `aaaaaa` | 0.000 | (placeholder — filtered) |
| `CorrectHorseBattery99` | 3.368 | MEDIUM |
| `mydogname123` | 3.418 | MEDIUM |
| `8f3aZq9wXk2vBm4nQpLt7Ry5U` | 4.644 | HIGH |

```mermaid
xychart-beta
    title "Shannon entropy of example secrets — threshold 4.30 bits/char"
    x-axis ["aaaaaa", "CorrectHorse", "mydogname", "8f3aZq9wXk"]
    y-axis "entropy (bits/char)" 0 --> 5
    bar [0.000, 3.368, 3.418, 4.644]
    line [4.3, 4.3, 4.3, 4.3]
```

### Key–Value Heuristic

The generic rule matches assignments of the form

```
(secret keyword)  (spaces)  :  or  =   (spaces)  (quote?)  (value)  (same quote?)
```

against a curated keyword set — `password`, `passwd`, `pwd`, `secret`,
`token`, `api_key`/`api-key`, `access_key`, `client_secret`, `private_key`,
`auth_token`, `bearer`, `authorization` — at a word boundary.

The value is then filtered through three **false-positive suppressors**:

1. **Placeholder blacklist** — `changeme`, `your_password_here`, `test`,
   `xxxx`, `null`, `none`, … (case-insensitive).
2. **URL rejection** — values beginning with `http` are configuration, not
   secrets.
3. **Member-expression rejection** — unquoted dotted identifiers such as
   `password = process.env.PASSWORD` or `token = os.environ.TOKEN` are code
   references, not literal secrets.

A **quote backreference** (`([\"']?)(value)\2`) guarantees that only correctly
balanced quotes match, eliminating `"abc123` unclosed-quote false positives.

### Binary Detection

Binary files are excluded before decoding. A file is classified as binary if,
within its first **8 192 bytes**, it contains a **NUL byte** (`0x00`) or more
than **30% control characters** (bytes `< 0x20` excluding tab, LF, CR). This
prevents garbage decoding, spurious matches, and wasted work on images,
archives, and compiled artifacts.

### Redaction & Masking

Reports must be shareable, so raw secrets are **never emitted by default**:

- `mask(secret)` keeps only the first and last **4 characters**, e.g.
  `ghp_AAA…AAAA` → `ghp_***AAAA`.
- Values shorter than or equal to `2 × keep` render as `********`.
- **Context lines** have *every* occurrence of the secret replaced with
  `********`, regardless of `--reveal` — context never leaks the secret.
- The full secret is emitted **only** when `--reveal` is explicitly passed.

---

## III. Architecture & Diagrams

### High-level architecture

```mermaid
flowchart TD
    A["CLI  secretscan PATH [flags]"] --> B["scanner.scan(path, opts)"]
    B --> C["Walk & filter<br/>ignores · globs · size · regular-file check"]
    C --> D["Read bytes (max 5 MiB)"]
    D --> E{"Binary?"}
    E -- "yes (NUL / >30% control)" --> F["Skip"]
    E -- "no" --> G["Decode UTF-8 · split lines"]
    G --> H["match_line(line, rule) × 16 rules"]
    H --> I["Cross-rule dedup<br/>specific wins over generic"]
    I --> J["SecretMatch<br/>file · line · column · secret · context"]
    J --> K["Reports<br/>console · JSON · SARIF · HTML"]
```

### Detection pipeline

```mermaid
flowchart LR
    LINE["source line"] --> S["specific provider regexes<br/>(15 automata)"]
    LINE --> G["generic key–value regex"]
    G --> V{"value ≥ 8 chars?"}
    V -- no --> D["dropped"]
    V -- yes --> P{"placeholder?<br/>URL?<br/>unquoted member expr?"}
    P -- yes --> D
    P -- no --> E["Shannon entropy H(X)"]
    E --> T{"H(X) ≥ 4.30?"}
    T -- yes --> HI["severity = HIGH"]
    T -- no --> ME["severity = MEDIUM"]
    S --> M["secret captured · masked for output"]
```

### Data flow

```mermaid
sequenceDiagram
    participant CLI
    participant SC as Scanner
    participant RU as Rules
    participant RE as Report
    CLI->>SC: scan(path)
    SC->>SC: walk files · filter ignores · stat check
    SC->>RU: match_line(line, rule)
    RU-->>SC: SecretMatch[]
    SC->>SC: dedup · annotate context (masked)
    SC-->>CLI: sorted matches
    CLI->>RE: to_json / to_sarif / render_html / format_console
    RE-->>CLI: masked report
```

### Severity distribution of the shipped rule set

```mermaid
pie showData
    title "Rule-set severity mix (16 rules)"
    "HIGH (12 rules)" : 12
    "MEDIUM (4 rules)" : 4
```

### Runtime complexity

```
runtime / file (relative)
   ▲
   │                        /
   │                      /          Scanning is O(n) in file size:
   │                    /            each line runs the 15 compiled
   │                  /              automata exactly once.
   │                /
   │              /
   │            /
   │         /
   └────────┴───────────────┬────────────────────►  file size (bytes)
                           │
                        5 MiB cap
                   (default --max-size)
```

---

## IV. Rule System

15 specific provider rules + 1 generic key–value rule.

| Rule ID | Detects | Pattern essence | Severity |
| --- | --- | --- | --- |
| `github-classic` | GitHub personal access token | `gh[pousr]_` + 36+ alnum | HIGH |
| `github-fine` | GitHub fine-grained token | `github_pat_` + 22+ | HIGH |
| `aws-access-key` | AWS access key ID | `AKIA`/`ASIA` + 16 base36 | HIGH |
| `aws-secret` | AWS secret access key | `aws_secret_access_key =` + 40 | HIGH |
| `aws-access-env` | AWS key ID assignment | `aws_access_key_id =` + 16–40 | MEDIUM |
| `slack` | Slack token | `xox` + `[baprs]-` + 10+ | HIGH |
| `stripe-live` | Stripe live secret key | `sk_live_` + 20+ | HIGH |
| `stripe-pk-live` | Stripe live publishable key | `pk_live_` + 20+ | MEDIUM |
| `stripe-test` | Stripe test key | `sk_test_` + 20+ | MEDIUM |
| `google-api` | Google API key | `AIza` + 35 | HIGH |
| `sendgrid` | SendGrid API key | `SG.` + `.` 16+ + 16+ | HIGH |
| `jwt` | JSON Web Token | `eyJ` `.` `.` 10+ each | HIGH |
| `private-key` | Private key block | `-----BEGIN … PRIVATE KEY-----` | HIGH |
| `npm-token` | npm access token | `npm_` + 36+ | HIGH |
| `pypi-token` | PyPI upload token | `pypi-` + 40+ | HIGH |
| `key-value` | Arbitrary `KEY = value` credential | keyword set + entropy ≥ 4.30 | MEDIUM/HIGH |

---

## V. Applications

### 1. Continuous integration / CD gates
Run `secretscan . --severity high` as a CI step; the exit code (`0`/`1`)
fail the pipeline the moment a high-severity credential is introduced, before
it reaches `main`. Emit `--sarif` output and upload it with
`github/codeql-action/upload-sarif` to surface findings directly in the
Security tab.

### 2. Pre-commit & local hygiene
Scan the working tree before committing to prevent accidental commits of
`.env` files, debug tokens, or hard-coded keys — cheap, zero-dependency, and
offline.

### 3. Incident response & leak triage
Point the scanner at a repository, archive, or export to enumerate all exposed
credential classes, their locations, and severities, then revoke and rotate
each one systematically.

### 4. Compliance & audit evidence
Generate JSON, SARIF, or self-contained HTML reports as auditable artifacts for
security reviews, PCI / SOC 2 / ISO 27001 narratives, and vendor assessments.
Masked reports are safe to attach to tickets.

### 5. Code review assistance
Highlight candidate secrets inline so reviewers can demand
secrets-manager/SSM/KMS indirection instead of literals.

### 6. Training & red-team exercises
Use entropy-tagged findings to demonstrate *why* random-looking values in
config files are dangerous — the Shannon-entropy graph makes the
"looks like prose" vs "looks like a key" distinction tangible.

### 7. Legacy-repository archaeology
Batch-scan decades-old monorepos to inventory dormant credentials before
archiving, migration, or public release.

---

## VI. Installation & Usage

Requires **Python 3.9+**. No runtime dependencies.

```sh
git clone https://github.com/sahusatya2008/Non-Pandas-Utility-Tool.git
cd Non-Pandas-Utility-Tool
uv pip install -e .        # or: pip install -e .
secretscan --version
```

### CLI reference

```
secretscan PATH [PATH...] [options]

  --json OUT              write a JSON report to OUT
  --html OUT              write a self-contained HTML report to OUT
  --sarif OUT             write a SARIF 2.1.0 report to OUT (GitHub code scanning)
  --ignore GLOB           additional ignore glob (repeatable)
  --no-default-ignores    disable the built-in ignore list
  --max-size BYTES        skip files larger than BYTES (default 5 MiB)
  --severity LEVEL        only report findings ≥ low | medium | high
  --exit-zero             exit 0 even when findings are present
  --reveal                emit full secrets (default: masked)
  --quiet, -q             print only the summary line
  --no-color              disable ANSI colors
  --version               print version and exit
```

**Exit codes:** `0` clean (or `--exit-zero`) · `1` findings · `2` usage error.

### Example

```sh
secretscan . \
  --ignore '*.lock' --ignore '*.min.js' \
  --severity high \
  --json   report.json \
  --sarif  report.sarif \
  --html   report.html
```

Console output (masked, `--no-color`):

```
src/aws.env
  HIGH AWS secret access key        abcd***/+AB (src/aws.env:1)
        aws_secret_access_key = "********"

src/tok.py
  HIGH GitHub personal access token ghp_***AAAA (src/tok.py:1)
        GH_TOKEN = "********"

secretscan: 2 finding(s) in 2 file(s)
```

JSON report (masked by default):

```json
{
  "tool": "secretscan",
  "version": "0.2.0",
  "scanned_files": 12,
  "summary": { "total": 2, "files": 2, "by_severity": { "high": 2 } },
  "findings": [
    {
      "file": "src/tok.py", "line": 1, "column": 12,
      "rule_id": "github-classic", "severity": "high",
      "secret": "ghp_***AAAA", "context": "GH_TOKEN = \"********\""
    }
  ]
}
```

SARIF 2.1.0 report (GitHub code scanning — always masked):

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "secretscan",
          "version": "0.2.0",
          "rules": [
            {
              "id": "github-classic",
              "shortDescription": { "text": "GitHub personal access token" },
              "defaultConfiguration": { "level": "error" },
              "properties": { "security-severity": "7.8" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "github-classic",
          "level": "error",
          "message": { "text": "GitHub personal access token detected" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/tok.py" },
                "region": { "startLine": 1, "startColumn": 12,
                            "snippet": { "text": "GH_TOKEN = \"********\"" } }
              }
            }
          ],
          "partialFingerprints": {
            "primaryLocationLineHash": "6bb7337a32c6...",
            "secretscanFingerprint": "4f82422671d8..."
          }
        }
      ]
    }
  ]
}
```

SARIF severity mapping (`level` / `security-severity`):

| Rule severity | SARIF `level` | `security-severity` |
| --- | --- | --- |
| `high` | `error` | `7.8` |
| `medium` | `warning` | `5.3` |
| `low` | `note` | `2.9` |

The report is validated against the official
`sarif-schema-2.1.0.json` and can be uploaded to GitHub code scanning, for
example with the `github/codeql-action/upload-sarif` action.

---

## VII. Security Design

`secretscan` treats *its own output* as an attack surface and defends it:

- **Default redaction.** Every output path (console, JSON, SARIF, HTML) masks
  secrets unless `--reveal` is given. `--reveal` is a deliberate, visible
  opt-in. SARIF snippets are always the masked context lines.
- **HTML injection resistance.** All user-controlled text — file names, rule
  names, severities, contexts, masked secrets — is HTML-escaped
  (`html.escape`) before interpolation, and the JavaScript shipped in the
  report is static (a self-contained filter). Hostile content such as
  `<script>alert(1)</script>` in a file name renders inert.
- **Terminal injection resistance.** Console output strips C0/C1 control
  characters (including ESC) from file names, contexts, and rule names, so a
  scanned file can never inject ANSI/OSC sequences into a terminal.
- **Valid-JSON guarantee.** Control characters in file names are escaped by
  the encoder; output always round-trips through `json.loads`.
- **Atomic report writes.** Reports are written to a unique
  `tempfile.mkstemp` file in the destination directory, flushed and
  `fsync`-ed, then moved into place with `os.replace`; no predictable temp
  names, no partial files, no leftover `.tmp` litter on failure.
- **Scan-side robustness.** Only regular files are read — FIFOs, sockets, and
  device nodes are skipped (no hangs on `/dev/…`). Directory symlinks are not
  followed, so a scan cannot escape its root. Oversized files are skipped via
  `--max-size` (default 5 MiB).
- **False-positive discipline.** Placeholder blacklist, URL rejection,
  member-expression rejection, balanced-quote enforcement, word boundaries,
  and cross-rule deduplication keep the signal-to-noise ratio high.

---

## VIII. Testing & Verification

The suite (56 tests) verifies behaviour at every layer:

| Layer | Coverage |
| --- | --- |
| **Rules** | Each provider regex matches its canonical token shape; entropy severity boundaries; placeholder/URL/member-expression suppression; quote balancing; masking invariants |
| **Scanner** | Single file, recursion, sorting, ignore globs, default ignores, binary/oversized/FIFO/symlink handling, cross-rule dedup, full-occurrence context masking |
| **Report** | JSON structure & redaction, reveal opt-in, summary counts, SARIF 2.1.0 structure/levels/fingerprints & schema validation, HTML escaping of hostile names, empty-report rendering, console summary/context, terminal-control stripping, atomic-write idempotence |
| **CLI** | Exit codes (0/1/2), severity filters, ignore flags, version handling, report-write error paths, `--max-size` validation |

```sh
python -m pytest -q        # 56 passed
```

Verification is also performed against the built wheel in a clean environment
(end-to-end scan → masked console/JSON/SARIF/HTML → SARIF schema
validation → structural HTML parse), and
package builds (`uv build`) are checked to succeed with `README.md`,
`LICENSE`, and `py.typed` included.

---

## IX. Thesis

### Abstract

Credential leakage is the most common initial-access vector in modern
software supply-chain attacks, yet most scanners either depend on heavy third
party tooling or flood teams with false positives. This work presents
**secretscan**, a zero-dependency secrets scanner that combines finite-automaton
pattern matching for known token shapes with a Shannon-entropy heuristic over
keyword-aware key–value assignments. A controlled design — fixed format
anchors, a 4.30 bits/char entropy decision boundary, and layered
false-positive suppression — yields deterministic, shareable, injection-safe
reports. An evaluation across 56 tests demonstrates correct detection across
all shipped rules, correct masking invariants, and robust handling of hostile
inputs.

### 1. Introduction

Developers routinely hard-code credentials into configuration, tests, and
infrastructure-as-code. Once committed, secrets propagate into forks,
caches, backups, and build logs; revocation and rotation are the only real
remedy. Automatic scanning is therefore a primary control, but its utility is
bounded by (a) detection rate for unknown token formats and (b) the false
positive burden on the reader. This thesis argues that a compact rule engine
anchored in information theory can maximise recall on ad-hoc credentials while
keeping the false positive rate low enough for routine use.

### 2. Problem Statement

Given a codebase `C` and a class of credential strings `S`, identify every
occurrence `(file, line, column) ∈ C × S` such that the string is a live
credential, and report it without (i) omitting secrets in novel formats,
(ii) overwhelming the user with prose, URLs, or code references, or
(iii) leaking the very secret being reported.

### 3. Related Work

- **gitleaks** — regex + entropy scanning for Git history; established the
  value of provider-pattern rules.
- **trufflehog** — popularised Shannon-entropy heuristics for secrets.
- **detect-secrets** (Yelp) — baseline heuristic engine with plugin rules.
- **git-secrets** — simple pattern blocking in commit hooks.
- **Semgrep / regex tools** — general-purpose but no secret-specific
  redaction, severities, or output safety.

`secretscan` differentiates itself by combining all three strengths —
provider patterns, entropy scoring, and secret-specific output hardening — in
one dependency-free package with a formal threat model for its own reports.

### 4. Theoretical Foundations

- **Automata theory.** Each provider regex is a finite automaton; matching is
  O(n) per line. Fixed prefixes and word boundaries constrain the language
  recognised to token-shaped strings, maximising precision.
- **Information theory.** Shannon entropy
  `H(X) = −Σ pᵢ log₂(pᵢ)` distinguishes machine-generated tokens
  (high H) from natural language (low H). The decision boundary at
  **4.30 bits/char** operationalises "random-looking" as a measurable property.
- **Redaction.** Output-transformation keeps the detection pipeline
  independent of the reporting pipeline: secret presence never depends on
  whether a report will be shared.

### 5. Methodology

1. **Rule authoring** — capture real token grammars, anchored and
   group-exact, with a severity per rule.
2. **Heuristic design** — keyword set, value-length floor (≥ 8 chars),
   placeholders, URL and member-expression rejection, quote balancing.
3. **Pipeline** — per-file regular-file/stat/size/binary gates, per-line rule
   sweep, cross-rule deduplication, context redaction, deterministic sort.
4. **Output hardening** — HTML escaping, terminal-control stripping, atomic
   writes, mask-by-default.
5. **Verification** — 56 unit/integration tests plus clean-environment wheel
   and end-to-end checks.

### 6. Evaluation

- **Detection.** All 15 provider rules pass against canonical token fixtures;
  the generic rule separates `CorrectHorseBattery99` / `mydogname123`
  (MEDIUM) from `8f3aZq9wXk2vBm4nQpLt7Ry5U` (HIGH) exactly at the 4.30
  threshold.
- **Precision controls.** Placeholders (`changeme`, `your_password_here`),
  URLs, unquoted member expressions (`process.env.PASSWORD`), and unbalanced
  quotes are all rejected by dedicated tests.
- **Redaction invariants.** Full secrets never appear in default console,
  JSON, SARIF, or HTML output; context masks every occurrence; `--reveal` is
  the single opt-in (SARIF remains masked).
- **Robustness.** FIFO/device nodes, oversized files, binary files, symlink
  escapes, hostile file names, and control-character injection are exercised
  in the suite. All 56 tests pass under warnings-as-errors.

### 7. Limitations & Future Work

- **No semantic analysis.** Values derived at runtime (e.g. from environment
  lookups in code) are not resolved; only literal occurrences are reported.
- **Language-dependent generic recall.** The generic rule targets assignment
  syntax; languages with unusual literal syntax may need rule extensions.
- **No Git-history traversal** yet — future work: commit/object scanning,
  ignore-pattern feedback, baseline/allow-list support, and interactive
  triage.

### 8. Conclusion

A small, dependency-free scanner that grounds its generic detection in
information theory and treats its own output as an attack surface achieves
correct detection across known and novel credential formats while keeping
reports safe to share. `secretscan` demonstrates that principled heuristics
plus disciplined output hardening are sufficient for production-grade secret
scanning.

### References

1. C. E. Shannon, *A Mathematical Theory of Communication*, Bell System
   Technical Journal, 1948.
2. GitHub, *Push protection for secret scanning* — documentation on blocking
   known secret formats at the remote.
3. gitleaks — https://github.com/gitleaks/gitleaks
4. trufflesecurity/trufflehog — https://github.com/trufflesecurity/trufflehog
5. Yelp/detect-secrets — https://github.com/Yelp/detect-secrets

---

## X. License & Prohibition

> **This project properly and exclusively belongs to Satya Narayan Sahu.**
> Copyright © 2026 Satya Narayan Sahu. **All rights reserved.**

This is a **proprietary, restrictive license**. The full legal text is in the
[`LICENSE`](LICENSE) file. In summary:

1. **No copying or reproduction.** You may not copy, duplicate, clone, fork
   (in the reproduction sense), translate, or otherwise reproduce the
   software, its source code, documentation, or diagrams, in whole or in part,
   without the prior express **written** permission of the owner.
2. **No commercial use.** You may not use the software — or any derivative,
   hosted service, or embeddable component built from it — for commercial,
   revenue-generating, or for-profit purposes without prior express **written**
   permission and, where applicable, a licensing agreement with the owner.
3. **No distribution or derivative works.** You may not distribute, publish,
   sublicense, sell, or create derivative works based on this software without
   permission.
4. **Limited inspection.** Permission to *view* the public repository does not
   grant any right to use, modify, or incorporate the software.
5. **No warranty.** The software is provided **as-is, without warranty of any
   kind**, express or implied, including fitness for a particular purpose.
   The owner is not liable for any damages arising from its use.
6. **Attribution & enforcement.** Any permitted use must retain this notice
   and attribute ownership to Satya Narayan Sahu. Unauthorised use constitutes
   infringement and will be pursued.

For permission requests or licensing enquiries, contact the owner.

---

*© 2026 Satya Narayan Sahu. All Rights Reserved. This project and all of its
contents — code, theory, diagrams, documentation, and thesis — belong
exclusively to Satya Narayan Sahu and may not be reproduced or used
commercially without prior written permission.*
