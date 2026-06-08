

import math
import re

import rules


def scan_file(file_path):
    """
    Scan one JavaScript/TypeScript file and return a list of findings.
    Each finding is a dictionary describing what suspicious thing was found.
    """
    # Try to read the file
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except OSError:
        # If we can't read the file, return empty results
        return []

    findings = []
    lines = source.splitlines()

    # Go through the file line by line
    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()

        # Skip comment lines (// ...) so we don't flag documentation text
        if stripped.startswith("//"):
            continue

        # --- Check for credential file access ---
        # (Amalfi §3.1: "Access to PII"; DONAPI BF1)
        # We add (?<![a-zA-Z_]) before the pattern so that "process.env"
        # doesn't accidentally match the ".env" credential path pattern.
        for pattern in rules.CREDENTIAL_PATHS:
            safe_pattern = r"(?<![a-zA-Z_])" + pattern
            match = re.search(safe_pattern, line)
            if match:
                findings.append({
                    "capability": "credential_access",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break  # only one finding per line per capability

        # --- Check for sensitive environment variable reads ---
        # (Amalfi §3.1 PII; DONAPI BF2)
        
        found_env = False
        for var in rules.SENSITIVE_ENV_VARS:
            # Match process.env.VARNAME or process.env['VARNAME']
            pattern = r"process\.env(?:\." + re.escape(var) + r"|\[[\'\"]" + re.escape(var) + r"[\'\"]\])"
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "sensitive_env_var",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                found_env = True
                break
        if found_env:
            pass  # already recorded above

        # --- Check for network / exfiltration APIs ---
        # (Amalfi §3.1 feature (c): "Network access")
        for pattern in rules.NETWORK_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "network_exfil",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for file system access ---
        # (Amalfi §3.1 feature (a): "File-system access")
        for pattern in rules.FILESYSTEM_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "filesystem_read",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for running shell commands ---
        # (Amalfi §3.1 feature (b): "Process creation")
        for pattern in rules.PROCESS_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "process_exec",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for dynamic code execution like eval() ---
        # (Amalfi §3.1 feature (c): "Dynamic code generation")
        for pattern in rules.DYNAMIC_CODE_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "dynamic_code",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for base64 encoding ---
        # (Amalfi §3.1: "Data encoding" — used to hide stolen data)
        for pattern in rules.ENCODING_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "encoding",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for VS Code specific dangerous APIs ---
        # These are our own contribution — none of the academic papers
        # covered VS Code extensions specifically.
        for pattern in rules.VSCODE_DANGEROUS_APIS:
            match = re.search(pattern, line)
            if match:
                findings.append({
                    "capability": "vscode_dangerous",
                    "file": str(file_path),
                    "line": line_number,
                    "snippet": stripped[:120],
                    "pattern": pattern,
                    "matched": match.group(0),
                })
                break

        # --- Check for outbound URLs (not localhost) ---
        match = re.search(rules.OUTBOUND_URL_PATTERN, line)
        if match:
            findings.append({
                "capability": "outbound_url",
                "file": str(file_path),
                "line": line_number,
                "snippet": stripped[:120],
                "pattern": rules.OUTBOUND_URL_PATTERN,
                "matched": match.group(0),
            })

    # Also check for obfuscation signals at the file level
    # (Amalfi §3.2: Shannon entropy as an obfuscation indicator)
    obfuscation_findings = _check_obfuscation(file_path, source, lines)
    findings.extend(obfuscation_findings)

    return findings


def _check_obfuscation(file_path, source, lines):
   
    findings = []

    # Calculate Shannon entropy
    entropy = _shannon_entropy(source)

    if entropy >= rules.ENTROPY_VERY_HIGH:
        findings.append({
            "capability": "obfuscation",
            "file": str(file_path),
            "line": 0,
            "snippet": "Shannon entropy = {:.2f} bits/char (very high, threshold is {})".format(
                entropy, rules.ENTROPY_VERY_HIGH
            ),
            "pattern": "entropy >= ENTROPY_VERY_HIGH",
            "matched": str(entropy),
        })
    elif entropy >= rules.ENTROPY_HIGH_THRESHOLD:
        findings.append({
            "capability": "obfuscation",
            "file": str(file_path),
            "line": 0,
            "snippet": "Shannon entropy = {:.2f} bits/char (high, threshold is {})".format(
                entropy, rules.ENTROPY_HIGH_THRESHOLD
            ),
            "pattern": "entropy >= ENTROPY_HIGH_THRESHOLD",
            "matched": str(entropy),
        })


    for i, line in enumerate(lines, start=1):
        if len(line) >= rules.LONG_LINE_THRESHOLD:
            findings.append({
                "capability": "obfuscation",
                "file": str(file_path),
                "line": i,
                "snippet": "Line {} is {} chars long (threshold is {})".format(
                    i, len(line), rules.LONG_LINE_THRESHOLD
                ),
                "pattern": "line_length >= LONG_LINE_THRESHOLD",
                "matched": str(len(line)),
            })
            break  # one finding is enough

    return findings


def _shannon_entropy(text):
   
    if not text:
        return 0.0

    # Count how many times each character appears
    char_counts = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1

    total_chars = len(text)
    entropy = 0.0

    for count in char_counts.values():
        probability = count / total_chars
        entropy -= probability * math.log2(probability)

    return entropy


def scan_manifest(manifest):
    
    findings = []
    scripts = manifest.get("scripts", {})

    for hook_name in rules.INSTALL_HOOK_FIELDS:
        command = scripts.get(hook_name)
        if command:
            findings.append({
                "capability": "install_hook",
                "file": "package.json",
                "line": 0,
                "snippet": '"{}" : "{}"'.format(hook_name, command),
                "pattern": "scripts." + hook_name,
                "matched": command,
            })

    return findings
