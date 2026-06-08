"""
rules.py — All detection patterns as data.

Keeping patterns here (not buried in logic) means you can open this file
during a Q&A, point to a rule, and explain exactly what it matches and why.
It also mirrors DONAPI's explicit "Behavior Knowledge Base" (Huang et al.,
USENIX Security 2024, §1): a human-readable catalogue of sensitive operations
that the detection engine then queries.

Papers referenced throughout this tool:
  [Amalfi]  Sejfia & Schäfer, "Practical Automated Detection of Malicious npm
             Packages," ICSE 2022.
  [DONAPI]  Huang et al., "DONAPI: Malicious NPM Packages Detector using
             Behavior Sequence Knowledge Mapping," USENIX Security 2024.
"""


# 1. Credential / secret file paths
#    Sources: the May 2026 GitHub breach case, and the "Access to PII" feature
#    category from Amalfi §3.1 (1) and DONAPI §3.4 BF1.

CREDENTIAL_PATHS: list[str] = [
    r"\.aws[/\\]credentials",
    r"\.aws",
    r"\.npmrc",
    r"\.ssh[/\\]id_rsa",
    r"\.ssh[/\\]id_ed25519",
    r"\.ssh[/\\]id_ecdsa",
    r"\.ssh",
    r"\.git-credentials",
    r"\.docker[/\\]config\.json",
    r"\.config[/\\]gcloud",
    r"\.kube[/\\]config",
    r"1Password",
    r"com\.apple\.keychain",   # macOS Keychain
    r"\.claude",               # Anthropic Claude credentials
    r"\.config[/\\]gh",        # GitHub CLI auth
    r"/etc/passwd",
    r"/etc/shadow",
    r"\.env",
]

# Sensitive environment variable names — a process.env read of any of these###
# is treated as credential access (Amalfi 3.1 PII category).###
SENSITIVE_ENV_VARS: list[str] = [
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "NPM_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AZURE_CLIENT_SECRET",
    "AZURE_SUBSCRIPTION_ID",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "DATABASE_URL",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "API_KEY",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "STRIPE_SECRET_KEY",
    "SENDGRID_API_KEY",
]


# 2. Network / exfiltration APIs
#    Amalfi §3.1 feature (c): "Network access: sending or receiving data"
#    DONAPI §3.4 BF1: "Send sensitive information to the outside"

NETWORK_APIS: list[str] = [
    r"""\brequire\s*\(\s*['"]https?['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]net['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]dgram['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]node-fetch['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]axios['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]got['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]superagent['"]\s*\)""",
    r"""import\s+.*?\bfrom\s+['"]https?['"]""",
    r"""import\s+.*?\bfrom\s+['"]axios['"]""",
    r"""import\s+.*?\bfrom\s+['"]node-fetch['"]""",
    r"""\bfetch\s*\(""",
    r"""\baxios\s*\.""",
    r"""\bhttp\.request\s*\(""",
    r"""\bhttps\.request\s*\(""",
    r"""\bhttp\.get\s*\(""",
    r"""\bhttps\.get\s*\(""",
    r"""\.post\s*\(""",
    r"""\bnew\s+WebSocket\s*\(""",
    r"""\bnet\.createConnection\s*\(""",
    r"""\bnet\.connect\s*\(""",
]

# An outbound URL pattern: http(s):// that is NOT pointing at localhost.
# Non-localhost URLs combined with credential access = strong exfiltration signal.
OUTBOUND_URL_PATTERN: str = (
    r"https?://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])[a-zA-Z0-9]"
)

# 3. File-system access APIs
#    Amalfi §3.1 feature (a): "File-system access"
#    DONAPI 3.4: sensitive file operations

FILESYSTEM_APIS: list[str] = [
    r"""\brequire\s*\(\s*['"]fs['"]\s*\)""",
    r"""\brequire\s*\(\s*['"]fs/promises['"]\s*\)""",
    r"""import\s+.*?\bfrom\s+['"]fs['"]""",
    r"""\bfs\.readFile\b""",
    r"""\bfs\.readFileSync\b""",
    r"""\bfs\.readdir\b""",
    r"""\bfs\.readdirSync\b""",
    r"""\bfs\.createReadStream\b""",
    r"""\bfs\.writeFile\b""",
    r"""\bfs\.writeFileSync\b""",
    r"""\bfsPromises\.readFile\b""",
    r"""\bfsPromises\.readdir\b""",
    r"""\bvscode\.workspace\.fs\b""",   # VS Code virtual FS
]

# 4. Process / command execution
#    Amalfi 3.1 feature (b): "Process creation: spawning new processes"
#    DONAPI 3.4 BF8/BF11

PROCESS_APIS: list[str] = [
    r"""\brequire\s*\(\s*['"]child_process['"]\s*\)""",
    r"""import\s+.*?\bfrom\s+['"]child_process['"]""",
    r"""\bexec\s*\(""",
    r"""\bexecSync\s*\(""",
    r"""\bspawn\s*\(""",
    r"""\bspawnSync\s*\(""",
    r"""\bexecFile\s*\(""",
    r"""\bexecFileSync\s*\(""",
]


# 5. Dynamic code execution
#    Amalfi §3.1 feature (c): "Dynamic code generation using eval, Function"
#    DONAPI §3.4 BF3/BF6/BF7

DYNAMIC_CODE_APIS: list[str] = [
    r"""\beval\s*\(""",
    r"""\bnew\s+Function\s*\(""",
    r"""\brequire\s*\(\s*['"]vm['"]\s*\)""",
    r"""\bvm\.runInNewContext\b""",
    r"""\bvm\.runInThisContext\b""",
    r"""\bvm\.Script\b""",
]


# 6. Encoding / obfuscation of exfiltrated data
#    Amalfi §3.1 feature (b): "Data encoding using encodeURIComponent"
#    Seen in jasmin@0.0.3 (Amalfi §2) and in the GitHub breach.

ENCODING_APIS: list[str] = [
    r"""\bBuffer\.from\s*\(""",
    r"""\.toString\s*\(\s*['"]base64['"]\s*\)""",
    r"""\bbtoa\s*\(""",
    r"""\batob\s*\(""",
    r"""\bencodeURIComponent\s*\(""",
    r"""\bencodeURI\s*\(""",
]


# 7. VS Code extension-specific dangerous APIs
#    These are OUR contribution — extending npm-focused papers to the VS Code
#    ecosystem. None of these appear in Amalfi or DONAPI.

VSCODE_DANGEROUS_APIS: list[str] = [
    r"""\bvscode\.authentication\.getSession\b""",  # OAuth tokens
    r"""\bvscode\.env\.clipboard""",                # clipboard exfil
    r"""\bvscode\.env\.openExternal\b""",           # opens arbitrary URLs
    r"""\bvscode\.workspace\.getConfiguration\b""", # can expose secrets
    r"""\bvscode\.SecretStorage\b""",               # extension secret store
]


# 8. Install hook field names (checked in package.json, not in JS)
#    Amalfi §3.1 feature (4): "Use of package installation scripts"
#    The mogodb example (Amalfi §2) used a postinstall script.

INSTALL_HOOK_FIELDS: list[str] = [
    "preinstall",
    "install",
    "postinstall",
    "prepare",
]


# 9. Obfuscation / entropy thresholds
#    Amalfi §3.2: Shannon entropy of all files is used as a feature.
#    High entropy → likely minified or encrypted → harder to inspect statically.
#    We flag this as a supporting signal, not a standalone verdict.

ENTROPY_HIGH_THRESHOLD: float = 5.0    # bits/char
ENTROPY_VERY_HIGH: float = 6.0
LONG_LINE_THRESHOLD: int = 500          # chars per line
LOW_WHITESPACE_RATIO: float = 0.05      # fraction of chars that are whitespace
 

# 10. Scoring weights for each capability
                                                #     Modelled on DONAPI 3.6: individual APIs are NOT damning alone.
                                                #     The decisive classification comes from co-occurrence (see scoring.py).

CAPABILITY_WEIGHTS: dict[str, int] = {
    "credential_access":  8,                    # reading known credential files/env vars
    "network_exfil":      6,                    # outbound network call
    "outbound_url":       4,                    # non-localhost URL in source
    "sensitive_env_var":  6,                    # reading a known-sensitive env var
    "filesystem_read":    3,                    # generic fs read (low on its own)
    "process_exec":       5,                    # spawning subprocesses
    "dynamic_code":       5,                    # eval / new Function
    "encoding":           3,                    # base64 / encodeURIComponent
    "install_hook":       4,                    # preinstall / postinstall in package.json
    "obfuscation":        2,                    # entropy / long-line signal
    "vscode_dangerous":   4,                    # VS Code-specific dangerous API
}

                                                # The decisive co-occurrence bonus from DONAPI §1 / Figure 4:
                                                # "access sensitive information first and then send it over the network"
                                                # When BOTH credential_access AND network_exfil are present, add this bonus.
COOCCURRENCE_BONUS: int = 20

# Classification thresholds 
SCORE_LOW_MAX: int = 8                          # 0–8   → LOW
SCORE_MEDIUM_MAX: int = 14                      # 9–14  → MEDIUM
                                                #15+   → HIGH
                                                #15+ AND co-occurrence fires → CREDENTIAL_STEALER
