# =============================================================================
# DevSecOps Pipeline Demo — AWS Infrastructure (Security-Hardened)
# Demonstrates AWS security best practices: IAM least privilege, encrypted S3,
# locked-down Security Groups, and CloudTrail audit logging.
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Environment = var.environment
      Project     = var.project_name
      ManagedBy   = "terraform"
    }
  }
}

# -----------------------------------------------------------------------------
# Data Sources
# -----------------------------------------------------------------------------
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# -----------------------------------------------------------------------------
# S3 Bucket — Application Data (Encrypted, Versioned, No Public Access)
# -----------------------------------------------------------------------------

# CKV_AWS_18: Ensure S3 bucket has access logging enabled
# CKV_AWS_19: Ensure S3 bucket has server-side encryption enabled
# CKV_AWS_21: Ensure S3 bucket has versioning enabled
# CKV_AWS_145: Ensure S3 bucket is encrypted with KMS CMK

resource "aws_s3_bucket" "app_data" {
  bucket        = "${var.project_name}-${var.environment}-data-${data.aws_caller_identity.current.account_id}"
  force_destroy = false

  tags = {
    Name        = "${var.project_name}-data"
    DataClass   = "internal"
    Encryption  = "aws-kms"
  }
}

# Security: Enable versioning for data recovery and audit trail
resource "aws_s3_bucket_versioning" "app_data" {
  bucket = aws_s3_bucket.app_data.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Security: Server-side encryption with KMS customer-managed key
resource "aws_s3_bucket_server_side_encryption_configuration" "app_data" {
  bucket = aws_s3_bucket.app_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

# Security: Block ALL public access — defense in depth
resource "aws_s3_bucket_public_access_block" "app_data" {
  bucket = aws_s3_bucket.app_data.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Security: Access logging — required for audit compliance
resource "aws_s3_bucket_logging" "app_data" {
  bucket = aws_s3_bucket.app_data.id

  target_bucket = aws_s3_bucket.logging.id
  target_prefix = "s3-access-logs/${var.project_name}/"
}

# Logging bucket for S3 access logs and CloudTrail
resource "aws_s3_bucket" "logging" {
  bucket        = "${var.project_name}-${var.environment}-logs-${data.aws_caller_identity.current.account_id}"
  force_destroy = false

  tags = {
    Name      = "${var.project_name}-logs"
    DataClass = "audit"
  }
}

resource "aws_s3_bucket_versioning" "logging" {
  bucket = aws_s3_bucket.logging.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logging" {
  bucket = aws_s3_bucket.logging.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "logging" {
  bucket = aws_s3_bucket.logging.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Bucket policy allowing CloudTrail to write logs
resource "aws_s3_bucket_policy" "logging" {
  bucket = aws_s3_bucket.logging.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.logging.arn}/cloudtrail/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      },
      {
        Sid       = "AllowCloudTrailCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.logging.arn
      }
    ]
  })
}

# -----------------------------------------------------------------------------
# IAM Role — Least Privilege (OWASP: Broken Access Control)
# -----------------------------------------------------------------------------

# Security: IAM role with minimal permissions — only S3 read on specific bucket
resource "aws_iam_role" "app_role" {
  name        = "${var.project_name}-${var.environment}-app-role"
  description = "Least-privilege role for the application — read-only S3 access"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowEC2Assume"
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = var.aws_region
          }
        }
      }
    ]
  })

  tags = {
    Name = "${var.project_name}-app-role"
  }
}

# Security: Inline policy scoped to specific bucket ARN only
resource "aws_iam_role_policy" "app_s3_read" {
  name = "${var.project_name}-s3-read-only"
  role = aws_iam_role.app_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowS3ListBucket"
        Effect = "Allow"
        Action = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.app_data.arn]
      },
      {
        Sid    = "AllowS3GetObject"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.app_data.arn}/*"]
      }
    ]
  })
}

# Instance profile for EC2
resource "aws_iam_instance_profile" "app_profile" {
  name = "${var.project_name}-${var.environment}-instance-profile"
  role = aws_iam_role.app_role.name
}

# -----------------------------------------------------------------------------
# VPC & Security Group — Restrictive Ingress (CIS AWS Benchmark)
# -----------------------------------------------------------------------------

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.project_name}-${var.environment}-vpc"
  }
}

# Security: Security Group with restricted ingress
# CKV_AWS_24: Ensure no security group allows ingress from 0.0.0.0/0 to port 22
# CKV_AWS_260: Ensure no security group allows ingress from 0.0.0.0/0 to port 80
resource "aws_security_group" "app_sg" {
  name        = "${var.project_name}-${var.environment}-app-sg"
  description = "Security group for app servers — HTTPS only from trusted CIDR"
  vpc_id      = aws_vpc.main.id

  # Security: Allow ONLY HTTPS from a specific trusted CIDR — not 0.0.0.0/0
  ingress {
    description = "HTTPS from trusted network only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.allowed_cidr]
  }

  # Security: Allow all outbound (required for package updates, API calls)
  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project_name}-app-sg"
  }
}

# -----------------------------------------------------------------------------
# CloudTrail — Audit Logging (CIS AWS Benchmark 3.x)
# -----------------------------------------------------------------------------

# Security: Multi-region CloudTrail with log file validation
# CKV_AWS_35: Ensure CloudTrail logs are encrypted at rest using KMS CMK
# CKV_AWS_36: Ensure CloudTrail log file validation is enabled
resource "aws_cloudtrail" "main" {
  name                          = "${var.project_name}-${var.environment}-trail"
  s3_bucket_name                = aws_s3_bucket.logging.id
  s3_key_prefix                 = "cloudtrail"
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  kms_key_id                    = var.kms_key_arn

  # Log S3 data events for the application bucket
  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.app_data.arn}/"]
    }
  }

  tags = {
    Name = "${var.project_name}-cloudtrail"
  }

  depends_on = [aws_s3_bucket_policy.logging]
}
