# Confidence of a `can_access` edge next to an unevaluated limit

Contract: `CLAUDE.md`, "Graph and chains (A2)", Identity policies.
Checked by `tests/test_edge_confidence.py`, which computes every figure in the
table from the evidence file.

**Question.** A principal has every S3 action on every resource, and ascc found
one limit next to it that it did not evaluate. How often does a read of the
bucket (`s3:GetObject`) still work?

**Answer: 0.6.** A rough share over public code, not a property of any one
account.

| Limit | Policies | Sources | Value | 90% interval |
|---|---|---|---|---|
| `bucket_policy` | 29 | 8 | 0.56 | 0.31 to 0.80 |
| `condition` | 9 | 4 | 0.50 | 0.19 to 0.81 |
| `deny_statement` | 1 | 1 | 0.33 | 0.03 to 0.78 |
| `permissions_boundary` | 33 | 8 | 0.64 | 0.38 to 0.86 |
| **any** | 72 | 14 | 0.60 | 0.39 to 0.78 |

The goal was 10 sources for each limit. None reached it, so one value stands for
all four. That was decided after the values by limit were seen.

## Method

1. 303 public repositories were searched for policies on 2026-12-28 (Terraform,
   CloudFormation, JSON). ascc's own functions picked those that leave a limit
   on an edge. Security scanners, deliberately vulnerable ranges and test
   directories were left out.
2. One request per policy went to a policy simulator: a read over HTTPS by an
   EC2 role in the account and organisation of the bucket.
3. A source is an organisation. It counts once: the mean over its policies that
   differ in what limits a read. The value is (k + 1) / (n + 2), chosen before
   any number was seen: no data would give 0.5.

15 of the 87 policies were set aside by hand: written for people (`people`), a
service control policy (`other_layer`), or a fragment in a text (`fragment`).

## Files

- `edge-confidence-2026-12-28.json`: one row per policy with its repository,
  commit, path and outcome. The policy texts are not copied. The scripts that
  collected them are not part of this repository.
- `edge-confidence-aws-2026-12-28.json`: 15 policies written for this check, and
  what AWS's own simulator (`iam:SimulateCustomPolicy`) said about each. The
  simulator used for the table gave the same answer for all 15.

## Limits

- Public code is no random sample of accounts, and nothing says that these
  policies stand next to full access on one principal.
- The deployer's own account, organisation and region are assumed for template
  parameters; a role named in a policy is taken as another role.
- An outcome says nothing about the security of the project it comes from: the
  simulated role has full access by construction.
- AWS's simulator takes a bucket policy for users only, not for roles.
