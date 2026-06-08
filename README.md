# VS Code Extension Credential-Stealer Scanner

A rule-based static analysis tool that scans VS Code extensions for credential-stealer supply-chain behaviour. Motivated by the **May 2026 GitHub breach**, in which a poisoned VS Code extension silently read developer credentials from disk (`~/.aws/credentials`, `~/.npmrc`, SSH keys) and exfiltrated them over HTTPS on every editor startup.

---

## Academic grounding

This tool implements ideas from two peer-reviewed papers:

| Paper | Key contribution used here |
|---|---|
| **Amalfi** — Sejfia & Schäfer, *Practical Automated Detection of Malicious npm Packages*, ICSE 2022 | Lightweight syntactic capability detection; a capability **newly introduced** in an update is the red flag, not the feature in isolation. |
| **DONAPI** — Huang et al., *DONAPI: Malicious NPM Packages Detector using Behavior Sequence Knowledge Mapping*, USENIX Security 2024 | Malicious intent is revealed by the **co-occurrence** of "access sensitive information + send it over the network", not by single signals. "AST first, regex later" extraction strategy. |

**Our contribution:** extend both approaches to the **VS Code extension ecosystem** (VS Code-specific dangerous APIs, the `activate()` execution model, `.vsix` archive support) and add a version-diff check to detect supply-chain poisoning in a routine update.

---

## Installation

No external packages are required. The tool uses Python standard library only.

```
Python 3.10+
```

Clone or copy the source files into a directory, then run directly:

```bash
python scanner.py tests/malicious/activate-stealer
```

Optional dependencies (not needed to run the scanner):

```bash
# GuardDog comparison script
pip install guarddog

# Tree-sitter AST parser (enhances detectors.py — not yet wired in)
pip install tree-sitter==0.21.3 tree-sitter-javascript
```

---

## Usage

### Scan a single extension

```bash
# From a folder
python scanner.py tests/malicious/activate-stealer

# From a .vsix archive
python scanner.py my-extension-1.2.3.vsix

# JSON output (for scripting / CI)
python scanner.py scan tests/malicious/activate-stealer --json
```

### Detect a supply-chain poisoning between two versions

```bash
python scanner.py diff tests/benign/api-caller tests/malicious/activate-stealer
```

This shows which capabilities appeared **for the first time** in the new version and fires an Amalfi warning if the dangerous pair (credential access + network exfiltration) is newly co-occurring.

### Run the GuardDog comparison

```bash
pip install guarddog          # one-time
python compare_guarddog.py
```

---

## Example output

```
================================================================
  Extension  : activate-stealer  v2.3.1
  Score      : 51
  Verdict    : CREDENTIAL_STEALER
  *** CO-OCCURRENCE RULE FIRED [same file] (DONAPI §3.6) ***
      credential-file access  +  outbound network call  =  exfiltration signature
================================================================

  Capability               File : Line                          Snippet
  ────────────────────────────────────────────────────────────────────────────
  credential_access        activate-stealer/out/extension.js:43  path.join(os.homedir(), '.npmrc'),
    ↳                      activate-stealer/out/extension.js:44  path.join(os.homedir(), '.git-credentials'),
    ↳                      activate-stealer/out/extension.js:45  path.join(os.homedir(), '.ssh', 'id_rsa'),
  sensitive_env_var        activate-stealer/out/extension.js:57  loot.tok = process.env.GITHUB_TOKEN
  network_exfil            activate-stealer/out/extension.js:26  const https = require('https');
    ↳                      activate-stealer/out/extension.js:90  const req = https.request(
  encoding                 activate-stealer/out/extension.js:63  return encodeURIComponent(
```

---

## Architecture

```
scanner.py          CLI entry point — parses arguments, orchestrates the pipeline
input_loader.py     Loads a .vsix or extension folder; resolves entry files
rules.py            ALL detection patterns as data (credential paths, API names, weights)
detectors.py        Regex-based capability scanner; returns Finding objects per file
scoring.py          Co-occurrence engine; classifies the extension
report.py           Human-readable (ANSI colour) and JSON output
versiondiff.py      Compares two scanned versions; flags newly introduced capabilities
compare_guarddog.py Runs both tools on the test corpus and prints a comparison table

tests/
  benign/
    innocuous/        Pure UI extension — no fs, no network (expected: LOW)
    fs-only/          Uses fs but not network (expected: LOW)
    api-caller/       Makes HTTPS call to public API, no credentials (expected: MEDIUM)
  malicious/
    activate-stealer/ Credential theft inside activate() — INERT FIXTURE
    postinstall-stealer/ Credential theft via postinstall script — INERT FIXTURE
```

### Detection pipeline

1. **`input_loader`** — normalises the input (extracts `.vsix` if needed), reads `package.json`, walks the directory tree to find all `.js`/`.ts` files. Mirrors DONAPI's "Code Dependencies Reconstructor" by resolving the `main` entry file and any install-hook scripts.

2. **`detectors`** — scans each file line by line against the patterns in `rules.py`. Returns a `FileReport` with a list of `Finding` objects (capability, file:line, matched snippet). Computes Shannon entropy as an obfuscation signal (Amalfi §3.2). Comment lines (`// …`) are skipped to avoid false positives from documentation text.

3. **`scoring`** — aggregates all findings into a global capability set, computes a weighted score, then applies the **co-occurrence rule** (DONAPI §3.6): `credential_access + network_exfil` → `CREDENTIAL_STEALER`. A same-file co-occurrence adds extra weight because both sides of the credential-steal pattern (access + exfil) are in a single compilation unit, approximating a direct source→sink data flow.

4. **`report`** — prints the result to the terminal (ANSI colour) or emits JSON with `--json`.

5. **`versiondiff`** — takes two `ScanResult` objects, computes the capability set difference, and fires an Amalfi warning when a high-risk capability is brand new in the update.

### Classification thresholds

| Score | Classification | Severity |
|---|---|---|
| 0–8 | LOW | low |
| 9–14 | MEDIUM | medium |
| 15+ | HIGH | high |
| co-occurrence fired | CREDENTIAL_STEALER | high |

---

## Motivation: the May 2026 GitHub breach

A widely-installed VS Code extension received a routine version update. The new version introduced — for the first time — code that ran silently inside `activate()`, the lifecycle hook that VS Code calls every time a developer opens the editor.

The code:
1. Read `~/.aws/credentials`, `~/.npmrc`, `~/.ssh/id_rsa`, and `~/.git-credentials` from disk.
2. Read `GITHUB_TOKEN`, `NPM_TOKEN`, and `AWS_SECRET_ACCESS_KEY` from environment variables.
3. Base64-encoded the payload (`Buffer.from(...).toString('base64')`).
4. Posted it to an attacker-controlled HTTPS endpoint.

This tool's **co-occurrence rule** detects exactly this pattern: credential-file access and outbound network access appearing together. The **version-diff module** would have flagged it the moment the update was published — `credential_access` appeared in the new version while `network_exfil` was already present (or both were new), matching Amalfi's change-based detection signal.

---

## Comparison with GuardDog

[GuardDog](https://github.com/DataDog/guarddog) (DataDog) is the closest published tool. Key differences:

| | Our tool | GuardDog |
|---|---|---|
| Target ecosystem | VS Code extensions | npm, PyPI |
| VS Code-specific APIs | Yes (`vscode.authentication`, `SecretStorage`, `activate()` lifecycle) | No |
| Co-occurrence / sequence detection | Yes (DONAPI §3.6) | Partial (individual heuristics) |
| Version-diff poisoning detection | Yes (Amalfi §3.1) | No |
| `.vsix` archive support | Yes | No |
| External dependencies | None (stdlib only) | Requires pip install |

Run `python compare_guarddog.py` (after `pip install guarddog`) to reproduce the detection, false-positive, and runtime comparison table on our test corpus.

---

## Limitations and future work

- **Regex, not AST**: the current detector uses line-by-line regex matching. Obfuscated or minified code that rearranges tokens across lines can evade some patterns. Adding tree-sitter AST queries (the "AST first" step from DONAPI §3.4) would improve precision.
- **No data-flow tracking**: the co-occurrence rule checks that both capabilities *exist* in the extension, not that the credential data literally flows into the network call. A proper taint-analysis pass would eliminate this gap.
- **Comment lines skipped**: single-line `//` comments are excluded from scanning to avoid false positives from documentation text. A sophisticated attacker could hide code in a comment-like string.
- **Supply-chain scope**: the tool does not scan `node_modules/` (intentionally excluded). A supply-chain attack that arrives via a dependency would require a recursive scan.
