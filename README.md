![Blast Radius Diagram](blast_radius_diagram.png)
# Blast Radius Checker

A tool that answers a question most security scanners don't ask:

> **"If this one key/role got stolen, what could an attacker actually do,
> how bad is it numerically, and what's the fixed version?"**

Most tools tell you "this policy looks risky" (vague). This tool traces
the actual chain, scores it, draws it, and generates a tightened
replacement policy you can diff against the original.

## The problem

Companies hand out AWS IAM keys/roles to apps and employees. It's
extremely common for these to have way more access than they need --
like giving someone a master key to the whole building when they only
needed one closet. The 2019 Capital One breach happened partly because
of exactly this kind of over-permissioned role.

## What it does

Point it at a real AWS IAM policy JSON file and it will:

1. **List everything the key/role can reach** (`iam_analyzer.py`)
2. **Score the risk of each permission** based on how dangerous the
   action is (delete > write > read) and how sensitive the resource
   looks (payment data, secrets, admin resources score higher)
3. **Draw a color-coded diagram** of the whole blast radius (`visualize.py`)
4. **Generate a tightened, safer version** of the policy automatically
   (`fix_policy.py`) -- removing wildcards and overly broad `Resource: "*"`
   grants, while flagging (not silently removing) destructive actions
   like `DeleteObject` for human review

### Example: before vs after

Running the analyzer on a real-shaped, overly-permissive sample policy:

```
TOTAL BLAST RADIUS SCORE: 197
RISK LEVEL: CRITICAL
```

After running `fix_policy.py` to auto-generate a tightened version and
re-scoring it:

```
TOTAL BLAST RADIUS SCORE: 122
RISK LEVEL: CRITICAL (still needs manual review of delete actions,
                       but wildcard/blanket access is gone)
```

That's a **38% reduction** just from removing wildcard actions and
`Resource: "*"` grants -- no manual policy review required to get there.

### The diagram

`visualize.py` generates `blast_radius_diagram.png` -- a graph with the
key in blue, and every action/resource it can reach colored by risk
(green = low, yellow = medium, orange = high, red = critical).

## How to run it

```bash
pip install graphviz --break-system-packages   # only needed for the diagram

python3 iam_analyzer.py     # prints the scored report
python3 visualize.py        # generates blast_radius_diagram.png
python3 fix_policy.py       # generates fixed_policy.json
```

All three read `sample_aws_policy.json` by default -- swap in any real
AWS IAM policy JSON (you can copy examples straight from AWS's own docs)
to analyze it instead.

## How the scoring works

- **Action risk**: wildcard actions (`s3:*`) score highest, then delete,
  then write, then read-only actions score lowest
- **Service risk**: `iam:*`, `secretsmanager:*`, and `kms:*` get extra
  weight because they enable privilege escalation or direct secret access
- **Resource risk**: ARNs/names containing words like `password`,
  `secret`, `admin`, `payment`, `backup`, or `token` score higher, and
  a bare `Resource: "*"` scores highest of all

## What I'd add next

- Pull policies live from a real AWS account via `boto3` instead of a
  local JSON file
- Cross-reference actual CloudTrail usage logs to tell the difference
  between "unused wildcard access" (safe to remove) and "actively used"
  (needs a real specific replacement, not just deletion)
- Web UI so you can paste a policy and see the diagram without running
  anything locally
