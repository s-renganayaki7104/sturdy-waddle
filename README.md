# Blast Radius Checker

A tiny tool that answers a question most security tools *don't* ask:

> **"If this one key/credential got stolen, what could an attacker actually reach?"**

## The problem

Companies hand out access keys (IAM keys, API keys, service tokens) to
apps and employees. It's really common for these keys to have way more
access than they actually need — like giving someone a master key to
the whole building when they only needed one closet.

Most security tools just flag "hey, this key has too much access" —
vague and not very actionable. This tool instead traces the **actual
chain**: if this key is stolen, here is exactly what it can reach, and
which parts of that chain are dangerous.

## What it does

Given a simple description of what a key can access (`sample_permissions.json`),
the script prints a tree of everything reachable, and flags anything
that looks sensitive (passwords, tokens, secrets, backups, admin access).

### Example output

```
If 'app-server-key' is stolen, an attacker can reach:

  -> Storage Bucket - user-uploads
       -> Customer Profile Photos
       -> Backup Config Files ⚠️ DANGEROUS
  -> Database - customer_orders
       -> Customer Emails
       -> Payment Tokens ⚠️ DANGEROUS
       -> Admin Password Backup ⚠️ DANGEROUS
  -> Logging Service
       -> Server Debug Logs

Total dangerous items found: 3
Recommendation: reduce this key's permissions (least privilege).
```

## How to run it

```bash
python3 blast_radius.py
```

That's it — no dependencies, no cloud account needed. It reads
`sample_permissions.json` in the same folder.

## Try it with your own data

Edit `sample_permissions.json` to describe a different key and what it
can access, then re-run the script. You can also point it at a
different file by changing the filename in `blast_radius.py`.

## What I'd add next

- Pull real permission data directly from AWS IAM policies instead of
  a hand-written JSON file
- Score the "blast radius" with a number (not just a count) so keys
  can be ranked by risk
- Output as an actual diagram/graph instead of a text tree
