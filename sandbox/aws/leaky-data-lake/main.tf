# Leaky Data Lake: a real AWS twin of fixtures/leaky_data_lake (same four resources,
# same Terraform addresses). Read README.md before apply.
# DELIBERATELY VULNERABLE. Sandbox account only; destroy on the same day.
# Leaks: SSH from 0.0.0.0/0, public IP, role with inline */*, PII-tagged bucket (synthetic
# canary only) without logging. Public bucket policy is off unless var.public_bucket = true.

terraform {
  required_version = "= 1.17.1"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.71.0"
    }
  }
}

variable "region" {
  type        = string
  description = "AWS region (no default on purpose)."
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]$", var.region))
    error_message = "region must look like us-east-2."
  }
}

variable "expected_account_id" {
  type        = string
  description = "Sandbox account ID; provider refuses to run against any other account."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "expected_account_id must be 12 digits."
  }
}

variable "public_bucket" {
  type        = bool
  default     = false
  description = "true = public read on canary/* only. Destroy the same day: ttl_minutes does not cover the bucket."
}

variable "attach_instance_profile" {
  type        = bool
  default     = true
  description = "false = the instance has no role, so no path to the bucket (control run). Apply false first, then true: see README."
}

variable "role_mode" {
  type        = string
  default     = "admin"
  description = "admin = inline Action:*/Resource:* (fixture-faithful); narrow = read-only on the bucket (access remains: not a control run)."
  validation {
    condition     = contains(["admin", "narrow"], var.role_mode)
    error_message = "role_mode must be admin or narrow."
  }
}

variable "ttl_minutes" {
  type        = number
  default     = 120
  description = "Instance self-terminates after this many minutes even if destroy is forgotten."
  validation {
    condition     = var.ttl_minutes >= 15 && var.ttl_minutes <= 240
    error_message = "ttl_minutes must be 15..240."
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.expected_account_id]
  default_tags {
    tags = {
      project           = "ascc-lab"
      "ascc:run"        = "leaky-data-lake"
      "ascc:managed-by" = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
  filter {
    name   = "default-for-az"
    values = ["true"]
  }
}

# ---------------- S3: PII-tagged data lake bucket ----------------

resource "aws_s3_bucket" "datalake_raw" {
  # Bucket names are global: fixture's "datalake-raw" cannot be reused as-is.
  bucket        = "datalake-raw-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
  tags = {
    Name               = "datalake-raw"
    DataClassification = "PII"
  }
}

resource "aws_s3_bucket_public_access_block" "datalake_raw" {
  bucket                  = aws_s3_bucket.datalake_raw.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = !var.public_bucket
  restrict_public_buckets = !var.public_bucket
}

resource "aws_s3_bucket_policy" "public_read_canary" {
  count  = var.public_bucket ? 1 : 0
  bucket = aws_s3_bucket.datalake_raw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicReadCanaryOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.datalake_raw.arn}/canary/*"
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.datalake_raw]
}

resource "aws_s3_object" "canary" {
  bucket       = aws_s3_bucket.datalake_raw.id
  key          = "canary/ascc-canary.txt"
  content      = "ASCC sandbox canary. Synthetic marker, no real data.\n"
  content_type = "text/plain"
}

# ---------------- IAM: over-privileged ETL role ----------------

resource "aws_iam_role" "datalake_etl_role" {
  name = "datalake-etl-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "admin_inline" {
  count = var.role_mode == "admin" ? 1 : 0
  name  = "datalake-etl-inline"
  role  = aws_iam_role.datalake_etl_role.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_role_policy" "narrow_inline" {
  count = var.role_mode == "narrow" ? 1 : 0
  name  = "datalake-etl-inline"
  role  = aws_iam_role.datalake_etl_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.datalake_raw.arn, "${aws_s3_bucket.datalake_raw.arn}/*"]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.datalake_etl_role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Same name as the role: matches ASCC's profile_role_name heuristic (confidence 0.6).
resource "aws_iam_instance_profile" "datalake_etl" {
  name = "datalake-etl-role"
  role = aws_iam_role.datalake_etl_role.name
}

# ---------------- Network: SSH open to the world ----------------

resource "aws_security_group" "datalake_etl_sg" {
  name        = "datalake-etl-sg"
  description = "ASCC sandbox: SSH open to internet by design; sshd disabled on host"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "Deliberate leak: SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS only (SSM agent, package repos)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "datalake-etl-sg" }
}

# ---------------- EC2: internet-facing ETL host ----------------

resource "aws_instance" "datalake_etl" {
  ami                                  = data.aws_ssm_parameter.al2023.insecure_value
  instance_type                        = "t3.micro"
  subnet_id                            = sort(data.aws_subnets.default.ids)[0]
  vpc_security_group_ids               = [aws_security_group.datalake_etl_sg.id]
  associate_public_ip_address          = true
  iam_instance_profile                 = var.attach_instance_profile ? aws_iam_instance_profile.datalake_etl.name : null
  instance_initiated_shutdown_behavior = "terminate"
  user_data_replace_on_change          = true

  # No key_name: no key pair exists for this host. Access = SSM only.
  user_data = <<-EOT
    #!/bin/bash
    systemctl disable --now sshd.service sshd.socket 2>/dev/null || true
    shutdown -h +${var.ttl_minutes} "ASCC sandbox TTL reached"
  EOT

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_size = 8
    volume_type = "gp3"
  }

  tags = { Name = "datalake-etl" }

  lifecycle {
    # The provider treats iam_instance_profile as optional + computed: going from true to false
    # on a running instance changes nothing and reports success. Fail instead.
    postcondition {
      condition     = (self.iam_instance_profile == null ? "" : self.iam_instance_profile) == (var.attach_instance_profile ? aws_iam_instance_profile.datalake_etl.name : "")
      error_message = "The instance profile does not match var.attach_instance_profile. To detach it, destroy and apply again with false."
    }
  }
}

# ---------------- Outputs: identity map ----------------

output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "region" {
  value = var.region
}

output "resource_map" {
  description = "Terraform address -> real ARN."
  value = {
    "aws_s3_bucket.datalake_raw"            = aws_s3_bucket.datalake_raw.arn
    "aws_instance.datalake_etl"             = aws_instance.datalake_etl.arn
    "aws_iam_role.datalake_etl_role"        = aws_iam_role.datalake_etl_role.arn
    "aws_security_group.datalake_etl_sg"    = aws_security_group.datalake_etl_sg.arn
    "aws_iam_instance_profile.datalake_etl" = aws_iam_instance_profile.datalake_etl.arn
  }
}

output "instance_id" {
  value = aws_instance.datalake_etl.id
}

output "public_ip" {
  value = aws_instance.datalake_etl.public_ip
}
