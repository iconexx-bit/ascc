# Leaky Data Lake on real AWS

> **Deliberately vulnerable.** Apply it only in a disposable sandbox account and
> destroy it on the same day.

A Terraform module that builds the resources of the synthetic fixture
[`fixtures/leaky_data_lake`](../../../fixtures/leaky_data_lake/README.md) in a real
account, so that Prowler, Trivy and Checkov can scan something that exists. This
directory holds the environment only: it contains no scan results.

## What is wrong here on purpose

| Resource | Deliberate leak |
|---|---|
| Security group | SSH open to `0.0.0.0/0` |
| EC2 instance | Public IP, IAM role attached |
| IAM role | Inline policy with `Action: *` on `Resource: *` |
| S3 bucket | Tagged `DataClassification=PII`, no access logging; public read on `canary/*` only with `public_bucket=true` |

The bucket holds one synthetic text file and no real data.

## What limits the damage

- The provider refuses any account other than `expected_account_id`.
- `sshd` is disabled at first boot and no key pair exists: the open port has nothing
  behind it. Access is through SSM only.
- IMDSv2 is required, with a hop limit of 1.
- The instance terminates itself after `ttl_minutes` (15 to 240).
- **The TTL covers the instance only.** The bucket, the role and the security group
  stay until `terraform destroy`. With `public_bucket=true` that is the control that
  matters.

## Control run: does the chain follow the cause?

ASCC should report the chain security group → instance → role → bucket only while the
instance has the role. Change one thing and scan twice, in this order:

1. `attach_instance_profile=false`: the instance has no role. Expected: no chain.
2. `attach_instance_profile=true`: the same instance gets the role. Expected: one chain.

The order matters. The AWS provider ignores a removed `iam_instance_profile` on a
running instance and reports success, so the reverse order would scan an unchanged
environment. A postcondition in `main.tf` fails the run in that case.

Result of the run on 2026-12-26: 0 chains without the role, 1 chain with it, on the same
instance. The findings and what they do not show are in
[`fixtures/leaky_data_lake_control_run`](../../../fixtures/leaky_data_lake_control_run/README.md).

`role_mode=narrow` is not a control: the role can still read the bucket, and ASCC
draws no edge for a policy that is not `*` on `*`.

## Use

```console
$ terraform init -lockfile=readonly
$ terraform plan -out sandbox.tfplan -var region=us-east-2 -var expected_account_id=<12 digits>
$ terraform apply sandbox.tfplan
$ terraform destroy -var region=us-east-2 -var expected_account_id=<12 digits>
```

State and plan files contain the account ID and are ignored by git.
