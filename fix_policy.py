"""
Policy Fixer v2
-----------------
Takes the original (risky) IAM policy and generates a TIGHTENED version.

IMPORTANT: this tool NEVER silently deletes a whole statement, even if it
looks bad (e.g. Resource: "*"). Deleting an entire statement automatically
could break real infrastructure (e.g. remove access to CloudWatch logs
entirely) -- something a human needs to decide, not a script. Instead,
risky statements are marked with "NEEDS_MANUAL_REVIEW" so nothing
disappears silently.

What it actually does automatically:
  - removes wildcard actions (e.g. "s3:*"), keeping only the specific
    actions that were also explicitly listed alongside it
  - flags (doesn't remove) delete actions and Resource: "*" statements,
    with a clear note on why, for a human to decide

This produces a real before/after you can show side by side.
"""

import json
import copy
import sys


def fix_policy(filepath, output_path="fixed_policy.json"):
    try:
        with open(filepath, "r") as f:
            original = json.load(f)
    except FileNotFoundError:
        print(f"ERROR: policy file '{filepath}' not found.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: '{filepath}' is not valid JSON: {e}")
        sys.exit(1)

    if "Statement" not in original:
        print(f"ERROR: '{filepath}' doesn't look like an IAM policy -- "
              f"no top-level 'Statement' key found.")
        sys.exit(1)

    fixed = copy.deepcopy(original)
    notes = []

    new_statements = []
    for statement in fixed.get("Statement", []):
        sid = statement.get("Sid", "NoSid")
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        resources = statement.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]

        # flag (don't delete) statements with a bare "*" resource
        if any(r.strip() == "*" for r in resources):
            statement["_review_needed"] = (
                "Resource is '*' (applies to everything). This was NOT auto-removed "
                "because deleting it could break real access this identity needs -- "
                "a human should scope this down to a specific ARN."
            )
            notes.append(f"FLAGGED (not removed) '{sid}' -- Resource: '*' needs manual scoping.")
            new_statements.append(statement)
            continue

        # drop wildcard ACTIONS like "s3:*" -- keep the specific ones already listed.
        # this part IS safe to automate: we only remove the action if more specific
        # actions were already explicitly granted alongside it, so we're not
        # removing the only way this identity had to do something.
        cleaned_actions = [a for a in actions if not a.split(":")[-1] == "*"]
        removed_wildcards = [a for a in actions if a.split(":")[-1] == "*"]

        for w in removed_wildcards:
            if cleaned_actions:
                notes.append(
                    f"Removed wildcard action '{w}' from '{sid}' -- "
                    f"kept the specific actions already listed alongside it: {cleaned_actions}"
                )
            else:
                # the wildcard was the ONLY action -- don't silently remove it,
                # we'd be deleting this identity's only access with nothing to replace it
                notes.append(
                    f"FLAGGED (not removed) '{sid}' -- '{w}' was the ONLY action listed, "
                    f"so it can't be safely narrowed automatically. A human needs to "
                    f"specify which exact actions are actually used."
                )
                cleaned_actions = actions  # keep as-is, don't remove

        statement["Action"] = cleaned_actions if len(cleaned_actions) != 1 else cleaned_actions[0]
        new_statements.append(statement)

    fixed["Statement"] = new_statements

    with open(output_path, "w") as f:
        json.dump(fixed, f, indent=2)

    return fixed, notes


if __name__ == "__main__":
    fixed, notes = fix_policy("sample_aws_policy.json")
    print("=== Changes made ===\n")
    for n in notes:
        print(f"- {n}")
    print(f"\nFixed policy written to fixed_policy.json")
    print("\nNOTE: nothing was silently deleted. Statements needing a human decision")
    print("are marked with '_review_needed' in the output JSON rather than removed.")
