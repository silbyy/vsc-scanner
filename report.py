

import json


def print_scan_report(result, as_json=False):
 
    if as_json:
        # JSON mode: print machine-readable output
        output = {
            "extension_name":     result["name"],
            "extension_version":  result["version"],
            "score":              result["score"],
            "classification":     result["verdict"],
            "severity":           result["severity"],
            "cooccurrence_fired": result["cooccurrence"],
            "same_file_cooccurrence": result["same_file"],
            "capabilities":       sorted(result["capabilities"]),
            "evidence": [
                {
                    "capability": f["capability"],
                    "file":       f["file"],
                    "line":       f["line"],
                    "snippet":    f["snippet"][:100],
                    "pattern":    f["pattern"],
                    "matched":    f["matched"],
                }
                for f in result["findings"]
            ],
        }
        print(json.dumps(output, indent=2))
        return

    print()
    print("=" * 60)
    print("  Extension : {}  v{}".format(result["name"], result["version"]))
    print("  Score     : {}".format(result["score"]))
    print("  Verdict   : {}".format(result["verdict"]))

    # Show a warning when the co-occurrence rule fired
    if result["cooccurrence"]:
        location = "same file" if result["same_file"] else "different files"
        print()
        print("  *** CO-OCCURRENCE RULE FIRED ({}) ***".format(location))
        print("  credential file access + outbound network call detected")
        print("  This matches the DONAPI (Huang et al. 2024) exfiltration pattern")

    print("=" * 60)

   
    if not result["findings"]:
        print("  No suspicious patterns found.")
        print()
        return

    # Group findings by capability type so the report is easier to read
    by_capability = {}
    for finding in result["findings"]:
        cap = finding["capability"]
        if cap not in by_capability:
            by_capability[cap] = []
        by_capability[cap].append(finding)

    print()
    print("  {:<22} {:<35} {}".format("Capability", "File : Line", "Snippet"))
    print("  " + "-" * 80)

    # Print findings grouped by capability
    # Show credential and network findings first since they're most important
    priority_order = [
        "credential_access",
        "sensitive_env_var",
        "network_exfil",
        "outbound_url",
        "install_hook",
        "filesystem_read",
        "process_exec",
        "dynamic_code",
        "encoding",
        "vscode_dangerous",
        "obfuscation",
    ]


    caps_to_print = priority_order + [c for c in by_capability if c not in priority_order]

    for cap in caps_to_print:
        if cap not in by_capability:
            continue

        findings_for_cap = by_capability[cap]

        # Show up to 3 findings per capability to keep the report concise
        for i, finding in enumerate(findings_for_cap[:3]):
            # Shorten the file 
            filepath = finding["file"]
            if "tests/" in filepath:
                filepath = filepath.split("tests/")[-1]

            line_num = finding["line"]
            if line_num:
                location = "{}:{}".format(filepath, line_num)
            else:
                location = filepath

            snippet = finding["snippet"][:50]

            if i == 0:
                print("  {:<22} {:<35} {}".format(cap, location, snippet))
            else:
                print("  {:<22} {:<35} {}".format("  ->", location, snippet))

        # If there are more than 3, say how many were hidden
        extra = len(findings_for_cap) - 3
        if extra > 0:
            print("  {:<22} ({} more)".format("  ->", extra))

    print()

    # Explain the verdict in plain language
    if result["cooccurrence"]:
        print("  WHY THIS IS FLAGGED AS CREDENTIAL_STEALER:")
        print("  The extension READS credential files AND makes OUTBOUND")
        print("  NETWORK CALLS. By itself, reading files is normal.")
        print("  By itself, making network calls is normal.")
        print("  But doing BOTH together is the signature of a credential")
        print("  stealer (DONAPI, Huang et al., USENIX Security 2024).")
        print("  This matches the May 2026 GitHub breach exactly.")
        print()


def print_diff_report(result, as_json=False):
    """
    Print the version comparison result to the screen.
    """
    if as_json:
        print(json.dumps({
            "old_version":          result["old_version"],
            "new_version":          result["new_version"],
            "new_capabilities":     sorted(result["new_capabilities"]),
            "removed_capabilities": sorted(result["removed_capabilities"]),
            "shared_capabilities":  sorted(result["shared_capabilities"]),
            "is_suspicious":        result["is_suspicious"],
            "verdict":              result["verdict"],
        }, indent=2))
        return

    print()
    print("=" * 60)
    print("  VERSION DIFF: v{}  ->  v{}".format(
        result["old_version"], result["new_version"]
    ))
    print("=" * 60)

    if result["new_capabilities"]:
        print("\n  NEW (appeared for the first time in this version):")
        for cap in sorted(result["new_capabilities"]):
            print("    + {}".format(cap))
    else:
        print("\n  No new capabilities introduced.")

    if result["removed_capabilities"]:
        print("\n  Removed (was in old version, gone in new):")
        for cap in sorted(result["removed_capabilities"]):
            print("    - {}".format(cap))

    if result["shared_capabilities"]:
        print("\n  Present in both versions:")
        for cap in sorted(result["shared_capabilities"]):
            print("    = {}".format(cap))

    print()
    print("  Verdict: {}".format(result["verdict"]))

    if result["is_suspicious"]:
        print()
        print("  *** AMALFI WARNING ***")
        print("  A dangerous capability appeared for the FIRST TIME in this")
        print("  update. Amalfi (Sejfia & Schäfer, ICSE 2022) showed that a")
        print("  capability newly introduced in an update is the red flag.")
        print("  The May 2026 GitHub breach followed this exact pattern:")
        print("  a trusted extension was poisoned in a routine update.")

    print()
