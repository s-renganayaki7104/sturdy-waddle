"""
Blast Radius Checker
---------------------
If ONE key/credential got stolen, what could an attacker actually reach?

This script reads a simple JSON file describing what a key can access,
and prints out a tree showing the full reach -- flagging anything
that looks dangerous along the way (like "password" or "token").
"""

import json

# words that make us go "uh oh" if we see them in a resource name
DANGER_WORDS = ["password", "token", "secret", "admin", "backup", "key"]


def load_permissions(filepath):
    """Open the JSON file and turn it into a Python dictionary we can use."""
    with open(filepath, "r") as f:
        data = json.load(f)
    return data


def is_dangerous(resource_name):
    """Check if a resource name contains any of our danger words."""
    lower_name = resource_name.lower()
    for word in DANGER_WORDS:
        if word in lower_name:
            return True
    return False


def print_tree(data):
    """Print the blast radius as a readable tree in the terminal."""
    key_name = data["key_name"]
    print(f"\nIf '{key_name}' is stolen, an attacker can reach:\n")

    danger_count = 0

    for entry in data["can_access"]:
        resource = entry["resource"]
        flag = " ⚠️ DANGEROUS" if is_dangerous(resource) else ""
        if flag:
            danger_count += 1
        print(f"  -> {resource}{flag}")

        for sub_resource in entry.get("leads_to", []):
            sub_flag = " ⚠️ DANGEROUS" if is_dangerous(sub_resource) else ""
            if sub_flag:
                danger_count += 1
            print(f"       -> {sub_resource}{sub_flag}")

    print(f"\nTotal dangerous items found: {danger_count}")
    if danger_count > 0:
        print("Recommendation: reduce this key's permissions (least privilege).")
    else:
        print("No obviously dangerous resources found in this chain.")


if __name__ == "__main__":
    permissions_data = load_permissions("sample_permissions.json")
    print_tree(permissions_data)
