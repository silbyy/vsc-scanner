


def diff_versions(old_result, new_result):
    

    old_capabilities = old_result["capabilities"]
    new_capabilities = new_result["capabilities"]

    # What capabilities are in the new version that weren't in the old?
    newly_introduced = new_capabilities - old_capabilities

    # What capabilities were removed between versions?
    removed = old_capabilities - new_capabilities

    # What capabilities are the same in both?
    shared = old_capabilities & new_capabilities

    # Is this suspicious?
    # It's suspicious when:
    # 1. At least one dangerous capability is brand new (wasn't in old version)
    # 2. AND the new version now has both sides of the credential-steal pattern:
    #    credential access + network exfiltration
    #
    # This catches both scenarios:
    # - Attacker adds credential access to an extension that already had network
    # - Attacker adds network access to an extension that already read files
    dangerous_caps = {"credential_access", "network_exfil"}
    has_new_dangerous = bool(dangerous_caps & newly_introduced)

    cred_in_new = ("credential_access" in new_capabilities or
                   "sensitive_env_var" in new_capabilities)
    net_in_new = "network_exfil" in new_capabilities

    is_suspicious = has_new_dangerous and cred_in_new and net_in_new

    # Build a verdict message
    if not newly_introduced:
        verdict = "No new capabilities introduced. Low update risk."
    elif is_suspicious:
        new_list = ", ".join(sorted(newly_introduced))
        verdict = (
            "HIGH SUSPICION - new version introduces [{}] and now has "
            "credential_access + network_exfil together. "
            "This matches the supply-chain poisoning pattern (Amalfi 2022).".format(new_list)
        )
    else:
        new_list = ", ".join(sorted(newly_introduced))
        verdict = "New capabilities: [{}]. Manual review recommended.".format(new_list)

    return {
        "old_version":          old_result["version"],
        "new_version":          new_result["version"],
        "new_capabilities":     newly_introduced,
        "removed_capabilities": removed,
        "shared_capabilities":  shared,
        "is_suspicious":        is_suspicious,
        "verdict":              verdict,
    }
