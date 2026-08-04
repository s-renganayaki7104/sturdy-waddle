"""
Blast Radius Checker v3
------------------------
Parses an AWS IAM policy (JSON) and answers:

  1. If this key/role is stolen, what can an attacker actually do?
  2. How risky is each permission, numerically? (blast radius SCORE)
  3. What's a tighter, safer version of this policy?

SCOPE / LIMITATIONS (read this before trusting the output):
  - This analyzes the ALLOW statements in a single identity-based policy.
  - It does NOT evaluate: Deny precedence, Conditions, permission boundaries,
    SCPs, resource-based policies, or cross-account trust relationships.
    Real AWS access evaluation depends on all of these. This tool is a
    triage heuristic, not a substitute for the AWS Policy Simulator or a
    full access-analysis tool.
  - Scoring weights are a simplified heuristic (see scoring_config.json's
    "_disclaimer" field), not a formally derived risk model.

No AWS account needed -- point it at any IAM policy JSON file.
"""

import json
import sys


CONFIG_PATH = "scoring_config.json"


def load_config(config_path=CONFIG_PATH):
    """Load scoring weights from the external config file, with a clear
    error message if it's missing or malformed -- rather than a raw
    traceback."""
    try:
        with open(config_path, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"ERROR: scoring config file '{config_path}' not found.")
        print("Make sure scoring_config.json is in the same folder as this script.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: scoring config file '{config_path}' has invalid JSON: {e}")
        sys.exit(1)


def score_action(action, config):
    """Score how risky a single action string is, e.g. 's3:DeleteObject'."""
    score = 0
    action_lower = action.lower()

    service = action.split(":")[0].lower() if ":" in action else ""
    verb = action.split(":")[1].lower() if ":" in action else action_lower

    # check the known privilege-escalation list FIRST -- this catches
    # dangerous actions like iam:PassRole that don't contain any of our
    # generic risk keywords (see scoring_config.json's _privilege_escalation_note)
    privesc = config.get("privilege_escalation_actions", {})
    if action_lower in privesc:
        score += privesc[action_lower]
        return score  # privesc score already reflects full severity, don't double-count

    action_verb_risk = config.get("action_verb_risk", {})
    if verb == "*":
        score += action_verb_risk.get("*", 0)
    else:
        for keyword, weight in action_verb_risk.items():
            if keyword != "*" and keyword in verb:
                score += weight
                break  # only count the strongest matching verb once

    high_stakes = config.get("high_stakes_services", {})
    if service in high_stakes:
        score += high_stakes[service]

    return score


def score_resource(resource, config):
    """Score how sensitive a resource ARN/name looks, plus flag if it's a wildcard."""
    score = 0
    resource_lower = resource.lower()

    if resource.strip() == "*":
        score += 15  # "any resource at all" is maximally dangerous

    for word in config.get("sensitive_resource_words", []):
        if word in resource_lower:
            score += 10

    return score


def analyze_policy(filepath, config_path=CONFIG_PATH):
    """Read an AWS IAM policy JSON file and return a list of scored findings.
    Raises friendly, specific errors instead of raw tracebacks on common
    mistakes (missing file, bad JSON, wrong structure)."""
    config = load_config(config_path)

    try:
        with open(filepath, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"ERROR: policy file '{filepath}' not found.")
        print("Check the filename and make sure it's in the current folder.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: '{filepath}' is not valid JSON: {e}")
        print("Tip: paste the file into a JSON validator (e.g. jsonlint.com) to find the typo.")
        sys.exit(1)

    if "Statement" not in data:
        print(f"ERROR: '{filepath}' doesn't look like an IAM policy -- "
              f"no top-level 'Statement' key found.")
        sys.exit(1)

    key_name = data.get("key_name", "unnamed-key")
    findings = []

    for statement in data.get("Statement", []):
        if statement.get("Effect") != "Allow":
            continue  # we only care about what's ALLOWED (that's the attack surface)
            # NOTE: this means an explicit Deny elsewhere that would actually
            # block this action is NOT accounted for -- see module docstring.

        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = statement.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        if not actions or not resources:
            continue  # malformed statement, skip rather than crash

        for action in actions:
            action_score = score_action(action, config)
            for resource in resources:
                resource_score = score_resource(resource, config)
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


def suggest_fixes(findings, config):
    """Look at the scored findings and generate plain-english fix suggestions."""
    suggestions = []
    seen = set()
    privesc = config.get("privilege_escalation_actions", {})

    for f in findings:
        action_lower = f["action"].lower()

        if action_lower in privesc and f["action"] not in seen:
            suggestions.append(
                f"'{f['action']}' is a known privilege-escalation primitive -- "
                f"an attacker with this permission may be able to grant themselves "
                f"broader access. Review whether this identity truly needs it."
            )
            seen.add(f["action"])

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

        if "delete" in action_lower and f["action"] not in seen:
            suggestions.append(
                f"Confirm '{f['action']}' is actually required -- delete permissions are high-impact "
                f"and often granted 'just in case' when read/write would be enough."
            )
            seen.add(f["action"])

    return suggestions


def print_report(key_name, findings, config=None):
    if config is None:
        config = load_config()

    print(f"\n=== Blast Radius Report: '{key_name}' ===")
    print("(heuristic triage score -- see module docstring for scope/limitations)\n")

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
    fixes = suggest_fixes(findings, config)
    if not fixes:
        print("No major issues found.")
    else:
        for i, fix in enumerate(fixes, 1):
            print(f"{i}. {fix}")


if __name__ == "__main__":
    config = load_config()
    key_name, findings = analyze_policy("sample_aws_policy.json")
    print_report(key_name, findings, config)
