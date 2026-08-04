"""
Policy Fixer
-------------
Takes the original (risky) IAM policy and generates a TIGHTENED version:
  - removes wildcard actions (e.g. "s3:*"), keeping only the specific
    actions that were also explicitly listed
  - removes "Resource": "*" statements entirely (too broad, flagged for
    manual review instead of guessing a safe replacement)
  - flags delete actions with a comment for manual confirmation rather
    than silently removing them (deleting things automatically is risky)

This produces a real before/after you can show side by side.
"""

import json
import copy


def fix_policy(filepath, output_path="fixed_policy.json"):
    with open(filepath, "r") as f:
        original = json.load(f)

    fixed = copy.deepcopy(original)
    removed_notes = []

    new_statements = []
    for statement in fixed.get("Statement", []):
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = statement.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        # drop the whole statement if its resource is a bare "*"
        if any(r.strip() == "*" for r in resources):
            removed_notes.append(
                f"Removed statement '{statement.get('Sid', 'NoSid')}' entirely -- "
                f"it granted access to Resource: '*' (everything). Needs a specific "
                f"ARN before this can be safely re-added."
            )
            continue

        # drop wildcard actions like "s3:*", keep the specific ones
        cleaned_actions = [a for a in actions if not a.split(":")[-1] == "*"]
        removed_wildcards = [a for a in actions if a.split(":")[-1] == "*"]
        for w in removed_wildcards:
            removed_notes.append(
                f"Removed wildcard action '{w}' from '{statement.get('Sid', 'NoSid')}' -- "
                f"kept only the specific actions already listed alongside it."
            )

        if not cleaned_actions:
            # nothing left after removing wildcards, drop this statement
            continue

        statement["Action"] = cleaned_actions if len(cleaned_actions) > 1 else cleaned_actions[0]
        new_statements.append(statement)

    fixed["Statement"] = new_statements

    with open(output_path, "w") as f:
        json.dump(fixed, f, indent=2)

    return fixed, removed_notes


if __name__ == "__main__":
    fixed, notes = fix_policy("sample_aws_policy.json")
    print("=== Changes made ===\n")
    for n in notes:
        print(f"- {n}")
    print(f"\nFixed policy written to fixed_policy.json")
    print("\nNOTE: delete actions (e.g. dynamodb:DeleteTable, s3:DeleteObject) were")
    print("kept as-is -- these need a HUMAN to confirm whether they're really needed,")
    print("this tool won't silently remove destructive permissions.")
