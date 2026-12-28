# Control run: one instance, without and with its role

Prowler's findings on the resources of
[`sandbox/aws/leaky-data-lake`](../../sandbox/aws/leaky-data-lake/README.md), applied
in a lab AWS account on 2026-12-26 and destroyed the same day. The module ran in three
steps and was scanned after each one:

| Step | What changed | Attack chains |
|---|---|---|
| 1 | the instance has no IAM role | 0 |
| 2 | the same instance gets the role | 1 |
| 3 | anonymous read is opened on `canary/*` | 1 |

Between steps 1 and 2 the only field that changed in Prowler's record of the instance
is `instance_profile`. In step 1 ASCC still drew the edge from the open security group
to the instance and the edge from the role to the bucket, so the zero is not an empty
scan.

## Files

- `without-role/prowler.json` and `with-role/prowler.json`: steps 1 and 2.
- `run.json`: the numbers of the whole run, step 3 included.

Each `prowler.json` (Prowler 5.46.0, OCSF JSON) keeps 24 of the 147 findings of its
scan: every FAIL on the security group, the instance, the role and the bucket, and the
one check on the instance that passes in this step and fails in the other. Records are
whole and in their original order. In the run itself ASCC also read Trivy and Checkov
results on the module, the same files in every step; they add no edge and are left out.

## What was replaced

The lab account ID is `123456789012` and the unique ID of the instance profile is
`AIPACKCEVSQ6C2EXAMPLE`, both from the AWS documentation.

SHA-256 of the full files, after the account ID was replaced:

| Step | SHA-256 |
|---|---|
| 1 | `1413de810cdb7d13177da03e397ac875f61d56e30d18dce667162175ca2c20b4` |
| 2 | `28f093b3c7c535395a58506c0b2de9699b8f99f8d01e85d93fe598fc6c37c280` |

## What this does not show

- The access itself was not tried: no request was made from the instance to the bucket.
  The chain says that the path exists in the configuration, at confidence 0.6.
- Service control policies, resource control policies and permission boundaries were not
  read, nor was the managed policy attached to the role; the chain says so in
  `unobserved_layers`. The bucket policy was read: there was none.
- In step 3 the canary file could be read by anyone (HTTP 200; listing stayed 403) and
  three more checks failed, but the number of chains did not change: ASCC draws no path
  from the internet to a public bucket.
- It is one run in one account.

Checked by `tests/test_control_run.py`.
