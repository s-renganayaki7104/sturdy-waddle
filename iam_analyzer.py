"""
Blast Radius Checker v2
------------------------
Parses a REAL AWS IAM policy (the actual JSON format AWS uses) and answers:

  1. If this key/role is stolen, what can an attacker actually do?
  2. How risky is each permission, numerically? (blast radius SCORE)
  3. What's a tighter, safer version of this policy?

No AWS account needed -- just point it at any IAM policy JSON file,
including ones you copy from AWS's own public documentation.
"""

import json

# --- risk scoring rules -----------------------------------------------

# how risky is the ACTION itself (independent of what it touches)
ACTION_RISK = {
    "*": 15,          # full wildcard action, e.g. "s3:*" -- can do anything
    "delete": 8,       # can destroy data
    "put": 4,          # can write/overwrite data
    "write": 4,
    "get": 1,          # read-only, lowest risk
    "describe": 1,
    "scan": 1,
    "list": 1,
}

# extra risk if the action's SERVICE is itself high-stakes
HIGH_STAKES_SERVICES = {
    "iam": 10,               # can change permissions -- privilege escalation risk
    "secretsmanager": 6,     # can read secrets directly
    "kms": 6,                # can decrypt things
}

# words in a RESOURCE name/ARN that make it extra sensitive
SENSITIVE_RESOURCE_WORDS = ["password", "secret", "admin", "payment", "backup", "token"]


def score_action(action):
    """Score how risky a single action string is, e.g. 's3:DeleteObject'."""
    score = 0
    action_lower = action.lower()

    service = action.split(":")[0].lower() if ":" in action else ""
    verb = action.split(":")[1].lower() if ":" in action else action_lower

    # wildcard actions like "s3:*" or just "*"
    if verb == "*":
        score += ACTION_RISK["*"]
    else:
        for keyword, weight in ACTION_RISK.items():
            if keyword != "*" and keyword in verb:
                score += weight
                break  # only count the strongest matching verb once

    if service in HIGH_STAKES_SERVICES:
        score += HIGH_STAKES_SERVICES[service]

    return score


def score_resource(resource):
    """Score how sensitive a resource ARN/name looks, plus flag if it's a wildcard."""
    score = 0
    resource_lower = resource.lower()

    if resource.strip() == "*":
        score += 15  # "any resource at all" is maximally dangerous

    for word in SENSITIVE_RESOURCE_WORDS:
        if word in resource_lower:
            score += 10

    return score


def analyze_policy(filepath):
    """Read an AWS IAM policy JSON file and return a list of scored findings."""
    with open(filepath, "r") as f:
        data = json.load(f)

    key_name = data.get("key_name", "unnamed-key")
    findings = []

    for statement in data.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue  # we only care about what's ALLOWED (that's the attack surface)

        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = statement.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        for action in actions:
            action_score = score_action(action)
            for resource in resources:
                resource_score = score_resource(resource)
                total = action_score + resource_score
                findings.append({
                    "sid": statement.get("Sid", "NoSid"),
                    "action": action,
                    "resource": resource,
                    "action_score": action_score,
                    "resource_score": resource_score,
                    "total_score": total,
                })

    return key_name, findings


def suggest_fixes(findings):
    """Look at the scored findings and generate plain-english fix suggestions."""
    suggestions = []
    seen = set()

    for f in findings:
        if "*" in f["action"].split(":")[-1] and f["action"] not in seen:
            suggestions.append(
                f"Replace wildcard action '{f['action']}' with the exact specific "
                f"actions actually needed -- wildcards grant far more than most apps use."
            )
            seen.add(f["action"])

        if f["resource"].strip() == "*" and f["resource"] not in seen:
            suggestions.append(
                f"Scope resource '*' down to a specific ARN for action '{f['action']}' -- "
                f"'*' means this permission applies to EVERY resource of that type in the account."
            )
            seen.add(f["resource"])

        if "delete" in f["action"].lower() and f["action"] not in seen:
            suggestions.append(
                f"Confirm '{f['action']}' is actually required -- delete permissions are high-impact "
                f"and often granted 'just in case' when read/write would be enough."
            )
            seen.add(f["action"])

    return suggestions


def print_report(key_name, findings):
    print(f"\n=== Blast Radius Report: '{key_name}' ===\n")

    total_score = 0
    for f in sorted(findings, key=lambda x: -x["total_score"]):
        total_score += f["total_score"]
        flag = " ⚠️" if f["total_score"] >= 15 else ""
        print(f"  [{f['sid']}] {f['action']}  ->  {f['resource']}"
              f"  (risk: {f['total_score']}){flag}")

    print(f"\nTOTAL BLAST RADIUS SCORE: {total_score}")

    if total_score >= 60:
        risk_level = "CRITICAL"
    elif total_score >= 30:
        risk_level = "HIGH"
    elif total_score >= 10:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    print(f"RISK LEVEL: {risk_level}")

    print("\n--- Suggested fixes ---")
    fixes = suggest_fixes(findings)
    if not fixes:
        print("No major issues found.")
    else:
        for i, fix in enumerate(fixes, 1):
            print(f"{i}. {fix}")


if __name__ == "__main__":
    key_name, findings = analyze_policy("sample_aws_policy.json")
    print_report(key_name, findings)
