

import rules


def score_extension(all_findings, name="", version=""):
    

    # Step 1: collect all the capability types we found
    
    capabilities_found = set()
    for finding in all_findings:
        capabilities_found.add(finding["capability"])

    # Step 2: calculate a score based on which capabilities are present
    score = 0
    for capability in capabilities_found:
        weight = rules.CAPABILITY_WEIGHTS.get(capability, 0)
        score += weight

    # Step 3: apply the co-occurrence rule — this is the KEY decision

    has_credential_access = ("credential_access" in capabilities_found or
                             "sensitive_env_var" in capabilities_found)
    has_network = "network_exfil" in capabilities_found
    cooccurrence_fired = has_credential_access and has_network
    # Step 4: check if both dangerous capabilities appear in the SAME file
    same_file = False
    if cooccurrence_fired:
        files_with_creds = set()
        files_with_network = set()
        for finding in all_findings:
            cap = finding["capability"]
            filepath = finding["file"]
            if cap in ("credential_access", "sensitive_env_var"):
                files_with_creds.add(filepath)
            elif cap == "network_exfil":
                files_with_network.add(filepath)
        overlap = files_with_creds & files_with_network
        if overlap:
            same_file = True
    # Step 5: add bonus points for the co-occurrence
    if cooccurrence_fired:
        score += rules.COOCCURRENCE_BONUS
        if same_file:
            score += 5  
    # Step 6: assign a final verdict
    if cooccurrence_fired:
        verdict = "CREDENTIAL_STEALER"
        severity = "high"
    elif score > rules.SCORE_MEDIUM_MAX:
        verdict = "HIGH"
        severity = "high"
    elif score > rules.SCORE_LOW_MAX:
        verdict = "MEDIUM"
        severity = "medium"
    else:
        verdict = "LOW"
        severity = "low"

    return {
        "name": name,
        "version": version,
        "score": score,
        "verdict": verdict,
        "severity": severity,
        "cooccurrence": cooccurrence_fired,
        "same_file": same_file,
        "capabilities": capabilities_found,
        "findings": all_findings,
    }
