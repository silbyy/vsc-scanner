

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path



# Test corpus definition


FIXTURES: list[dict] = [
    {
        "name":       "innocuous",
        "path":       "tests/benign/innocuous",
        "ground_truth": "BENIGN",
        "expected_our": "LOW",
    },
    {
        "name":       "fs-only",
        "path":       "tests/benign/fs-only",
        "ground_truth": "BENIGN",
        "expected_our": "LOW",
    },
    {
        "name":       "api-caller",
        "path":       "tests/benign/api-caller",
        "ground_truth": "BENIGN",
        "expected_our": "MEDIUM", 
    },
    {
        "name":       "activate-stealer",
        "path":       "tests/malicious/activate-stealer",
        "ground_truth": "MALICIOUS",
        "expected_our": "CREDENTIAL_STEALER",
    },
    {
        "name":       "postinstall-stealer",
        "path":       "tests/malicious/postinstall-stealer",
        "ground_truth": "MALICIOUS",
        "expected_our": "CREDENTIAL_STEALER",
    },
]



# Run our scanner


def run_our_scanner(path: str) -> tuple[str, float]:
    """Return (classification, elapsed_seconds)."""
    t0 = time.perf_counter()
    result = subprocess.run(
        [sys.executable, "scanner.py", "scan", path, "--json"],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0
    try:
        data = json.loads(result.stdout)
        return data.get("classification", "ERROR"), elapsed
    except json.JSONDecodeError:
        return "ERROR", elapsed



# Run GuardDog


def guarddog_available() -> bool:
    return shutil.which("guarddog") is not None


def run_guarddog(path: str) -> tuple[str, float]:
   
    t0 = time.perf_counter()
    result = subprocess.run(
        ["guarddog", "npm", "scan", "--path", path, "--output-format", "json"],
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - t0

    # GuardDog exits with code 1 when it finds issues and 0 when clean.
    # Parse the JSON output to count findings.
    output = result.stdout.strip() or result.stderr.strip()
    try:
        data = json.loads(output)
        # GuardDog JSON has an "issues" list.
        issues = data.get("issues", [])
        if not issues:
            return "CLEAN (0 rules)", elapsed
        rules_fired = {i.get("rule_name", "?") for i in issues}
        return f"{len(issues)} issue(s): {', '.join(sorted(rules_fired))}", elapsed
    except (json.JSONDecodeError, TypeError):
        # Fallback: use exit code.
        if result.returncode == 0:
            return "CLEAN", elapsed
        # Extract a one-line summary from stderr/stdout.
        lines = (output or "no output").splitlines()
        summary = lines[0][:60] if lines else "error"
        return f"issues detected ({summary})", elapsed


# Print comparison table


def _verdict_marker(our: str, ground_truth: str) -> str:
    """TP / FP / FN / TN relative to ground truth."""
    is_malicious = ground_truth == "MALICIOUS"
    flagged = our in ("CREDENTIAL_STEALER", "HIGH")
    if is_malicious and flagged:
        return "TP"   # true positive
    if is_malicious and not flagged:
        return "FN"   # false negative — missed attack
    if not is_malicious and flagged:
        return "FP"   # false positive — wrong alarm
    return "TN"       # true negative — correctly not flagged


def run_comparison() -> None:
    gd_avail = guarddog_available()
    if not gd_avail:
        print(
            "[NOTE] GuardDog not found.  Install with:  pip install guarddog\n"
            "       The table below shows only our scanner results.\n"
        )

    # Column widths
    w = {"name": 22, "truth": 10, "our": 20, "our_t": 8, "gd": 48, "gd_t": 8, "tp": 6}
    sep = "-" * (sum(w.values()) + len(w) * 3)

    header = (
        f"{'Fixture':<{w['name']}} "
        f"{'Truth':<{w['truth']}} "
        f"{'Our verdict':<{w['our']}} "
        f"{'s':<{w['our_t']}} "
        f"{'GuardDog':<{w['gd']}} "
        f"{'s':<{w['gd_t']}} "
        f"{'Result':<{w['tp']}}"
    )
    print()
    print("Comparison: our scanner vs. GuardDog")
    print("=" * len(header))
    print(header)
    print(sep)

    tp = tn = fp = fn = 0
    gd_tp = gd_tn = gd_fp = gd_fn = 0

    for fix in FIXTURES:
        our_verdict, our_t = run_our_scanner(fix["path"])
        marker = _verdict_marker(our_verdict, fix["ground_truth"])

        if marker == "TP": tp += 1
        elif marker == "TN": tn += 1
        elif marker == "FP": fp += 1
        else: fn += 1

        if gd_avail:
            gd_verdict, gd_t = run_guarddog(fix["path"])
            gd_marker = _verdict_marker(
                "CREDENTIAL_STEALER" if "issue" in gd_verdict.lower() else "LOW",
                fix["ground_truth"],
            )
            if gd_marker == "TP": gd_tp += 1
            elif gd_marker == "TN": gd_tn += 1
            elif gd_marker == "FP": gd_fp += 1
            else: gd_fn += 1
            gd_col = f"{gd_verdict:<{w['gd']}}"
            gd_t_col = f"{gd_t:<{w['gd_t']}.2f}"
        else:
            gd_col = f"{'(not installed)':<{w['gd']}}"
            gd_t_col = f"{'—':<{w['gd_t']}}"

        print(
            f"{fix['name']:<{w['name']}} "
            f"{fix['ground_truth']:<{w['truth']}} "
            f"{our_verdict:<{w['our']}} "
            f"{our_t:<{w['our_t']}.2f} "
            f"{gd_col} "
            f"{gd_t_col} "
            f"{marker:<{w['tp']}}"
        )

    print(sep)
    print(f"\nOur scanner  — TP:{tp}  TN:{tn}  FP:{fp}  FN:{fn}  "
          f"Precision:{tp/(tp+fp) if (tp+fp) else 'N/A':.0%}  "
          f"Recall:{tp/(tp+fn) if (tp+fn) else 'N/A':.0%}")
    if gd_avail:
        print(f"GuardDog     — TP:{gd_tp}  TN:{gd_tn}  FP:{gd_fp}  FN:{gd_fn}  "
              f"Precision:{gd_tp/(gd_tp+gd_fp) if (gd_tp+gd_fp) else 'N/A':.0%}  "
              f"Recall:{gd_tp/(gd_tp+gd_fn) if (gd_tp+gd_fn) else 'N/A':.0%}")

    print("""
Notes
-----
* Our MEDIUM verdict on api-caller is CORRECT (network present, not malicious)
  and is counted as TN because the threshold for "detected as attack" is HIGH
  or CREDENTIAL_STEALER.

* GuardDog targets generic npm packages (npm, PyPI).  It has no rules for:
    - VS Code extension-specific APIs (vscode.authentication, SecretStorage)
    - The activate()-time execution model
    - Version-diff poisoning detection (Amalfi §3.1)
  This is the primary motivation for our tool.

* Runtime: our scanner uses pure stdlib regex — no subprocess, no network,
  no grammar compilation.  It is typically faster than GuardDog on small
  extensions.
""")


if __name__ == "__main__":
    run_comparison()
