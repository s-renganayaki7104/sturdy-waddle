# Blast Radius Checker

A tool that answers a question most security scanners don't ask:

> **"If this one key/role got stolen, what could an attacker actually do,
> how bad is it numerically, and what's the fixed version?"**

Most tools tell you "this policy looks risky" (vague). This tool traces
the specific chain, scores it, draws it, and generates a tightened
replacement policy you can diff against the original.

![Blast Radius Diagram](blast_radius_diagram.png)

## The problem

Companies hand out AWS IAM keys/roles to apps and employees. It's
extremely common for these to have way more access than they need --
like giving someone a master key to the whole building when they only
needed one closet.

## What it does

Point it at an AWS IAM policy JSON file and it will:

1. **List everything the key/role can reach** (`iam_analyzer.py`)
2. **Score the risk of each permission** -- see "How the scoring works" below
3. **Detect known privilege-escalation actions** (e.g. `iam:PassRole`,
   `sts:AssumeRole`) that don't contain obvious risk keywords but are
   some of the most dangerous IAM actions that exist
4. **Draw a color-coded diagram** of the whole blast radius (`visualize_no_install.py`)
5. **Generate a tightened version** of the policy (`fix_policy.py`) --
   see "How the fixer works" below for exactly what it will and won't
   change automatically

### Example: before vs after

```
TOTAL BLAST RADIUS SCORE: 297
RISK LEVEL: CRITICAL
```

After running `fix_policy.py`:

```
TOTAL BLAST RADIUS SCORE: 252
RISK LEVEL: CRITICAL (wildcard actions removed; remaining risk is
                       flagged for manual review, not auto-fixed --
                       see "How the fixer works" below)
```

That's a smaller automatic reduction than a more aggressive fixer would
claim -- on purpose. The score stays CRITICAL because things like
`iam:PassRole` and `Resource: "*"` genuinely need a human decision, not
a script silently guessing. A tool that claims to fully "fix" IAM risk
automatically would be lying about what it can safely know.

## Scope and limitations (read this before trusting the output)

This is a **triage heuristic**, not a full IAM policy evaluator. Real AWS
access decisions depend on things this tool does not currently model:

- **Deny precedence** -- an explicit Deny elsewhere (in this policy, an
  SCP, or a permission boundary) can override an Allow this tool reports
- **Conditions** -- an Allow with a narrow `Condition` block is much less
  risky than an unconditional one; this tool doesn't parse Conditions
- **Cross-account trust / resource-based policies** -- who can assume a
  role, and what that role can touch in *other* accounts, isn't modeled
- **Only single policies** -- it doesn't combine multiple attached
  policies the way AWS actually evaluates effective permissions

For an authoritative answer to "what can this identity actually do,"
use the [AWS IAM Policy Simulator](https://policysim.aws.amazon.com/) or
[AWS IAM Access Analyzer](https://aws.amazon.com/iam/access-analyzer/).
This tool is meant for **fast first-pass triage** -- flagging obviously
risky patterns (wildcards, PassRole, sensitive-looking resource names)
before a human does the real analysis.

## How the scoring works

Weights live in `scoring_config.json`, not hardcoded in the script, so
they're visible and editable without touching code. Read the file's
`_disclaimer` field: **these numbers are a simplified heuristic**, not
derived from a formal risk framework (FAIR, DREAD) or real incident
data. They exist to rank permissions relative to each other for
triage, not as an authoritative severity score.

- **Action risk**: wildcard actions (`s3:*`) score highest, then delete,
  then write, then read-only actions score lowest
- **Privilege-escalation actions**: a specific list (`iam:PassRole`,
  `iam:AttachRolePolicy`, `sts:AssumeRole`, etc.) is scored on its own,
  since these are dangerous regardless of whether they contain generic
  risk keywords like "delete"
- **Service risk**: `iam`, `secretsmanager`, `kms`, and `sts` get extra
  weight because they enable privilege escalation or direct secret access
- **Resource risk**: ARNs/names containing sensitive-sounding words
  (see `scoring_config.json`) score higher, and a bare `Resource: "*"`
  scores highest of all

## How the fixer works

`fix_policy.py` deliberately does **not** delete whole statements
automatically, even ones that look bad (e.g. `Resource: "*"`) --
auto-deleting a statement could break real access something depends on
(logging, monitoring, etc). Instead:

- **Auto-fixed**: wildcard actions like `s3:*` are narrowed to the
  specific actions already listed alongside them in the same statement
  (safe, because we're not removing the only way to do something)
- **Flagged, not removed**: statements with `Resource: "*"`, or where a
  wildcard action was the *only* action granted, get a
  `"_review_needed"` note added to the output JSON explaining why a
  human needs to decide, instead of silently disappearing

## How to run it

```bash
pip install networkx matplotlib --break-system-packages

python3 iam_analyzer.py          # prints the scored report
python3 fix_policy.py            # generates fixed_policy.json
python3 visualize_no_install.py  # generates blast_radius_diagram.png
```

All scripts read `sample_aws_policy.json` and `scoring_config.json` by
default -- swap in any real AWS IAM policy JSON to analyze it instead.

## What I'd add next

- Parse `Condition` blocks and reduce risk score for narrowly-scoped Allows
- Support combining multiple attached policies for one identity
- Pull policies live from a real AWS account via `boto3`
- Cross-reference CloudTrail usage logs to tell "unused wildcard access"
  (safe to remove) apart from "actively used" (needs a specific replacement)
