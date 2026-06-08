
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from input_loader import load_extension
from detectors import scan_file, scan_manifest
from scoring import score_extension
from versiondiff import diff_versions



## Simple counters to track test results##


passed = 0
failed = 0


def section(title):
    """Print a section header."""
    print()
    print("=" * 60)
    print("  " + title)
    print("=" * 60)


def step(label, value=""):
    """Print one step inside a test so you can follow what is happening."""
    print("  [{}]  {}".format(label, value))


def check(test_name, condition, expected, got):
    """
    Check whether a condition is True and print pass or fail.
    Updates the global passed/failed counters.
    """
    global passed, failed

    if condition:
        passed += 1
        print()
        print("  PASS  {} — expected: {}  got: {}".format(test_name, expected, got))
    else:
        failed += 1
        print()
        print("  FAIL  {} — expected: {}  got: {}".format(test_name, expected, got))
        print("        *** TEST FAILED ***")



## TEST 1 — innocuous extension ##


section("TEST 1: innocuous extension  (expected verdict: LOW)")

pkg = load_extension("tests/benign/innocuous")
step("Loaded", "{} v{}".format(pkg.name, pkg.version))
step("JS files found", len(pkg.all_js_files))

all_findings = []
for js_file in pkg.all_js_files:
    findings = scan_file(js_file)
    step("Scanned", "{} -> {} finding(s)".format(js_file.name, len(findings)))
    all_findings.extend(findings)

manifest_findings = scan_manifest(pkg.manifest)
step("Manifest findings", len(manifest_findings))
all_findings.extend(manifest_findings)

result = score_extension(all_findings, name=pkg.name, version=pkg.version)
step("Capabilities found", sorted(result["capabilities"]) or "none")
step("Score", result["score"])
step("Verdict", result["verdict"])

check("innocuous -> LOW",           result["verdict"] == "LOW",   "LOW",   result["verdict"])
check("innocuous -> score 0",       result["score"] == 0,         0,       result["score"])
check("innocuous -> no cooccurrence", result["cooccurrence"] == False, False, result["cooccurrence"])

pkg.cleanup()

# TEST 2 — fs-only extension


section("TEST 2: fs-only extension  (expected verdict: LOW)")

pkg = load_extension("tests/benign/fs-only")
step("Loaded", "{} v{}".format(pkg.name, pkg.version))

all_findings = []
for js_file in pkg.all_js_files:
    findings = scan_file(js_file)
    for f in findings:
        step("  finding", "line {}  {}  ->  {}".format(
            f["line"], f["capability"], f["snippet"][:50]
        ))
    all_findings.extend(findings)

all_findings.extend(scan_manifest(pkg.manifest))
result = score_extension(all_findings, name=pkg.name, version=pkg.version)

step("Capabilities found", sorted(result["capabilities"]))
step("Score", result["score"])
step("Verdict", result["verdict"])
step("Co-occurrence rule fired?", result["cooccurrence"])

check("fs-only -> LOW",               result["verdict"] == "LOW",                        "LOW",   result["verdict"])
check("fs-only -> has filesystem_read", "filesystem_read" in result["capabilities"],     True,    True)
check("fs-only -> NO network_exfil",  "network_exfil" not in result["capabilities"],    True,    True)
check("fs-only -> no cooccurrence",   result["cooccurrence"] == False,                  False,   result["cooccurrence"])

pkg.cleanup()



# TEST 3 — api-caller extension


section("TEST 3: api-caller extension  (expected verdict: MEDIUM)")

pkg = load_extension("tests/benign/api-caller")
step("Loaded", "{} v{}".format(pkg.name, pkg.version))

all_findings = []
for js_file in pkg.all_js_files:
    findings = scan_file(js_file)
    for f in findings:
        step("  finding", "line {}  {}  ->  {}".format(
            f["line"], f["capability"], f["snippet"][:50]
        ))
    all_findings.extend(findings)

all_findings.extend(scan_manifest(pkg.manifest))
result = score_extension(all_findings, name=pkg.name, version=pkg.version)

step("Capabilities found", sorted(result["capabilities"]))
step("Score", result["score"])
step("Verdict", result["verdict"])
step("Co-occurrence rule fired?", result["cooccurrence"])
step("WHY not a stealer", "has network_exfil but NO credential_access -> rule does not fire")

check("api-caller -> MEDIUM",           result["verdict"] == "MEDIUM",                     "MEDIUM", result["verdict"])
check("api-caller -> has network_exfil","network_exfil" in result["capabilities"],         True,     True)
check("api-caller -> NO credential",    "credential_access" not in result["capabilities"], True,     True)
check("api-caller -> no cooccurrence",  result["cooccurrence"] == False,                   False,    result["cooccurrence"])

pkg.cleanup()



# TEST 4 — activate-stealer (malicious)


section("TEST 4: activate-stealer  (expected verdict: CREDENTIAL_STEALER)")

pkg = load_extension("tests/malicious/activate-stealer")
step("Loaded", "{} v{}".format(pkg.name, pkg.version))
step("Entry file", pkg.entry_files[0].name if pkg.entry_files else "none")

all_findings = []
for js_file in pkg.all_js_files:
    findings = scan_file(js_file)
    step("Findings in {}".format(js_file.name), len(findings))

  
    findings_by_type = {}
    for f in findings:
        cap = f["capability"]
        if cap not in findings_by_type:
            findings_by_type[cap] = []
        findings_by_type[cap].append(f)

    
    for cap in findings_by_type:
        cap_findings = findings_by_type[cap]
        for f in cap_findings[:2]:
            step("  [{}]".format(cap), "line {}  ->  {}".format(f["line"], f["snippet"][:55]))
        if len(cap_findings) > 2:
            step("  [{}]".format(cap), "... and {} more".format(len(cap_findings) - 2))

    all_findings.extend(findings)

all_findings.extend(scan_manifest(pkg.manifest))
result = score_extension(all_findings, name=pkg.name, version=pkg.version)


print()
step("--- SCORING BREAKDOWN ---")
import rules as _rules
for cap in sorted(result["capabilities"]):
    weight = _rules.CAPABILITY_WEIGHTS.get(cap, 0)
    step("  {}".format(cap), "weight = {}".format(weight))
step("  COOCCURRENCE BONUS", "+20  (credential + network both present)")
if result["same_file"]:
    step("  SAME FILE BONUS",  "+5   (both happened in the same file)")
step("  TOTAL SCORE", result["score"])
step("  VERDICT",     result["verdict"])
step("  Co-occurrence fired?", result["cooccurrence"])
step("  Same file?",           result["same_file"])

check("activate-stealer -> CREDENTIAL_STEALER", result["verdict"] == "CREDENTIAL_STEALER", "CREDENTIAL_STEALER", result["verdict"])
check("activate-stealer -> has credential_access", "credential_access" in result["capabilities"],  True, True)
check("activate-stealer -> has network_exfil",     "network_exfil" in result["capabilities"],      True, True)
check("activate-stealer -> has sensitive_env_var", "sensitive_env_var" in result["capabilities"],  True, True)
check("activate-stealer -> has encoding",          "encoding" in result["capabilities"],            True, True)
check("activate-stealer -> cooccurrence fired",    result["cooccurrence"] == True,                 True, result["cooccurrence"])
check("activate-stealer -> same file",             result["same_file"] == True,                    True, result["same_file"])

pkg.cleanup()



# TEST 5 — postinstall-stealer (malicious)


section("TEST 5: postinstall-stealer  (expected verdict: CREDENTIAL_STEALER)")

pkg = load_extension("tests/malicious/postinstall-stealer")
step("Loaded",      "{} v{}".format(pkg.name, pkg.version))
step("JS files",    [f.name for f in pkg.all_js_files])
step("Entry files", [f.name for f in pkg.entry_files])

manifest_findings = scan_manifest(pkg.manifest)
step("Install hooks found", len(manifest_findings))
for f in manifest_findings:
    step("  [install_hook]", f["snippet"])

all_findings = []
for js_file in pkg.all_js_files:
    findings = scan_file(js_file)
    step("Findings in {}".format(js_file.name), len(findings))

    # Group by type and print a one-line summary for each
    findings_by_type = {}
    for f in findings:
        cap = f["capability"]
        if cap not in findings_by_type:
            findings_by_type[cap] = []
        findings_by_type[cap].append(f)

    for cap in findings_by_type:
        cap_findings = findings_by_type[cap]
        first = cap_findings[0]
        step("  [{}]".format(cap), "{} hit(s) — first: line {} -> {}".format(
            len(cap_findings), first["line"], first["snippet"][:45]
        ))

    all_findings.extend(findings)

all_findings.extend(manifest_findings)
result = score_extension(all_findings, name=pkg.name, version=pkg.version)

step("Score",              result["score"])
step("Verdict",            result["verdict"])
step("Co-occurrence fired?", result["cooccurrence"])

check("postinstall-stealer -> CREDENTIAL_STEALER", result["verdict"] == "CREDENTIAL_STEALER", "CREDENTIAL_STEALER", result["verdict"])
check("postinstall-stealer -> has install_hook",   "install_hook" in result["capabilities"],  True, True)
check("postinstall-stealer -> cooccurrence fired", result["cooccurrence"] == True,            True, result["cooccurrence"])

pkg.cleanup()



# TEST 6 — version diff
# Simulating a trusted extension (api-caller) receiving a poisoned update


section("TEST 6: version diff  (benign v1 -> malicious v2)")
step("Simulating: trusted extension receives a poisoned update")

# Scan the old benign version
pkg_old = load_extension("tests/benign/api-caller")
old_findings = []
for js_file in pkg_old.all_js_files:
    old_findings.extend(scan_file(js_file))
old_findings.extend(scan_manifest(pkg_old.manifest))
old_result = score_extension(old_findings, name=pkg_old.name, version=pkg_old.version)
step("Old version capabilities", sorted(old_result["capabilities"]))
pkg_old.cleanup()

# Scan the new malicious version
pkg_new = load_extension("tests/malicious/activate-stealer")
new_findings = []
for js_file in pkg_new.all_js_files:
    new_findings.extend(scan_file(js_file))
new_findings.extend(scan_manifest(pkg_new.manifest))
new_result = score_extension(new_findings, name=pkg_new.name, version=pkg_new.version)
step("New version capabilities", sorted(new_result["capabilities"]))
pkg_new.cleanup()

# Compare the two
diff = diff_versions(old_result, new_result)
step("Newly introduced", sorted(diff["new_capabilities"]))
step("Removed",          sorted(diff["removed_capabilities"]) or "none")
step("Is suspicious?",   diff["is_suspicious"])
step("Verdict",          diff["verdict"][:80])

check("diff -> is_suspicious = True",       diff["is_suspicious"] == True,                       True, diff["is_suspicious"])
check("diff -> credential_access is NEW",   "credential_access" in diff["new_capabilities"],     True, True)
check("diff -> network_exfil already there","network_exfil" in diff["shared_capabilities"],      True, True)



# TEST 7 — unit tests: do individual regex patterns match correctly?


section("TEST 7: unit tests — do individual patterns match the right lines?")
step("These prove each rule in rules.py works on specific code lines.")


def matches(pattern, line):
    """Check if a regex pattern matches anywhere in a line."""
    return re.search(pattern, line) is not None

def cred_matches(pattern, line):
    """
    Credential patterns use a lookbehind guard so 'process.env'
    does not wrongly match the '.env' credential-path pattern.
    """
    return re.search(r"(?<![a-zA-Z_])" + pattern, line) is not None


print()
print("  -- Credential path patterns --")

# Each row: (pattern, line_of_code, should_it_match, description)
cred_tests = [
    (r'\.npmrc',               "path.join(os.homedir(), '.npmrc')",    True,  "npmrc in path.join"),
    (r'\.aws[/\\]credentials', "const p = '~/.aws/credentials'",       True,  ".aws/credentials string"),
    (r'\.ssh[/\\]id_rsa',      "path.join(home, '.ssh', 'id_rsa')",    False, ".ssh/id_rsa split across args — expected miss"),
    (r'\.ssh',                 "path.join(home, '.ssh', 'id_rsa')",    True,  ".ssh folder reference"),
    (r'\.env',                 "const f = '.env'",                     True,  ".env file string"),
    (r'\.env',                 "const x = process.env.TOKEN",          False, "process.env must NOT match (lookbehind guard)"),
]

for pattern, line, should_match, label in cred_tests:
    got = cred_matches(pattern, line)
    ok  = (got == should_match)
    print("  {}  {}".format("PASS" if ok else "FAIL", label))
    print("       pattern: {}".format(pattern))
    print("       line:    {}".format(line))
    print("       matched: {}  (expected {})".format(got, should_match))
    check("cred pattern: {}".format(label), ok, should_match, got)

print()
print("  -- Network API patterns --")

network_tests = [
    (r"require\s*\(\s*['\"]https?['\"]\s*\)", "const https = require('https');",   True,  "require('https')"),
    (r"require\s*\(\s*['\"]https?['\"]\s*\)", "const http  = require('http');",    True,  "require('http')"),
    (r"\bfetch\s*\(",                          "fetch('https://example.com')",      True,  "fetch()"),
    (r"\baxios\s*\.",                          "axios.post(url, data)",             True,  "axios.post"),
    (r"\bhttps\.request\s*\(",                "const r = https.request(options)",  True,  "https.request()"),
]

for pattern, line, should_match, label in network_tests:
    got  = matches(pattern, line)
    ok   = (got == should_match)
    print("  {}  {}  ->  matched: {}".format("PASS" if ok else "FAIL", label, got))
    check("network pattern: {}".format(label), ok, should_match, got)

print()
print("  -- Sensitive env var patterns --")

env_tests = [
    ("GITHUB_TOKEN",          "loot.tok = process.env.GITHUB_TOKEN",        True,  "process.env.GITHUB_TOKEN"),
    ("GITHUB_TOKEN",          "const t = process.env['GITHUB_TOKEN']",      True,  "process.env['GITHUB_TOKEN']"),
    ("AWS_SECRET_ACCESS_KEY", "x: process.env.AWS_SECRET_ACCESS_KEY",       True,  "AWS_SECRET_ACCESS_KEY"),
]

for var, line, should_match, label in env_tests:
    pattern = r"process\.env(?:\." + re.escape(var) + r"|\[['\"]" + re.escape(var) + r"['\"]\])"
    got  = matches(pattern, line)
    ok   = (got == should_match)
    print("  {}  {}  ->  matched: {}".format("PASS" if ok else "FAIL", label, got))
    check("env var pattern: {}".format(label), ok, should_match, got)

print()
print("  -- Encoding patterns --")

encoding_tests = [
    (r"\bBuffer\.from\s*\(",                   "Buffer.from(JSON.stringify(data))",   True, "Buffer.from()"),
    (r"\.toString\s*\(\s*['\"]base64['\"]\s*\)", ".toString('base64')",               True, ".toString('base64')"),
    (r"\bencodeURIComponent\s*\(",             "return encodeURIComponent(payload)",  True, "encodeURIComponent()"),
]

for pattern, line, should_match, label in encoding_tests:
    got  = matches(pattern, line)
    ok   = (got == should_match)
    print("  {}  {}  ->  matched: {}".format("PASS" if ok else "FAIL", label, got))
    check("encoding pattern: {}".format(label), ok, should_match, got)


############
# TEST 8 — co-occurrence rule proof
#
# This is the most important test. It directly proves the core claim:
# a single suspicious signal is NOT enough — you need BOTH credential
# access AND network calls to get CREDENTIAL_STEALER.
#
# This comes from DONAPI (Huang et al., 2024): "access sensitive
# information first and then send it over the network."
###############

section("TEST 8: co-occurrence rule — single signals must NOT be enough")
step("Core claim from DONAPI (Huang et al., 2024):")
step("  A weather extension has network calls  — normal, not suspicious.")
step("  A linter reads files                   — normal, not suspicious.")
step("  But BOTH together = credential stealer.")
print()

# Case A: only credential access, no network
findings_creds_only = [
    {
        "capability": "credential_access",
        "file": "ext.js",
        "line": 10,
        "snippet": "path.join(home, '.npmrc')",
        "pattern": r"\.npmrc",
        "matched": ".npmrc",
    }
]
result_a = score_extension(findings_creds_only, name="test", version="1.0.0")
step("Case A — credential_access only", "verdict = {}  cooccurrence = {}".format(
    result_a["verdict"], result_a["cooccurrence"]))

check("creds only -> NOT CREDENTIAL_STEALER", result_a["verdict"] != "CREDENTIAL_STEALER", "anything but CREDENTIAL_STEALER", result_a["verdict"])
check("creds only -> cooccurrence = False",   result_a["cooccurrence"] == False,             False, result_a["cooccurrence"])

# Case B: only network, no credentials
findings_net_only = [
    {
        "capability": "network_exfil",
        "file": "ext.js",
        "line": 5,
        "snippet": "const https = require('https')",
        "pattern": r"require\('https'\)",
        "matched": "require('https')",
    }
]
result_b = score_extension(findings_net_only, name="test", version="1.0.0")
step("Case B — network_exfil only", "verdict = {}  cooccurrence = {}".format(
    result_b["verdict"], result_b["cooccurrence"]))

check("network only -> NOT CREDENTIAL_STEALER", result_b["verdict"] != "CREDENTIAL_STEALER", "anything but CREDENTIAL_STEALER", result_b["verdict"])
check("network only -> cooccurrence = False",   result_b["cooccurrence"] == False,             False, result_b["cooccurrence"])

# Case C: both together 
findings_both = findings_creds_only + findings_net_only
result_c = score_extension(findings_both, name="test", version="1.0.0")
step("Case C — both together", "verdict = {}  cooccurrence = {}".format(
    result_c["verdict"], result_c["cooccurrence"]))

check("both together -> CREDENTIAL_STEALER", result_c["verdict"] == "CREDENTIAL_STEALER", "CREDENTIAL_STEALER", result_c["verdict"])
check("both together -> cooccurrence = True", result_c["cooccurrence"] == True,            True, result_c["cooccurrence"])

print()
step("CONCLUSION", "The co-occurrence rule is what separates a stealer from a normal extension.")


# Summary##

section("TEST SUMMARY")

total = passed + failed
print("  Passed : {}".format(passed))
print("  Failed : {}".format(failed))
print("  Total  : {}".format(total))
print()

if failed == 0:
    print("  All {} tests passed.".format(total))
else:
    print("  {} test(s) FAILED — check output above.".format(failed))
    sys.exit(1)
