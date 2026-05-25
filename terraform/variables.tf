# =============================================================================
# Variables — Parameterized for security and environment flexibility
# =============================================================================

variable "aws_region" {
  description = "AWS region for resource deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (controls naming and access policies)"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "Environment must be one of: dev, staging, prod."
  }
}

variable "project_name" {
  description = "Project name used for resource naming and tagging"
  type        = string
  default     = "devsecops-demo"
}

variable "allowed_cidr" {
  description = "CIDR block allowed to access the application via HTTPS. Restrict to your organization's IP range — never use 0.0.0.0/0 in production."
  type        = string
  default     = "10.0.0.0/8"
}

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key for encryption at rest (S3, CloudTrail). Required for compliance with CIS AWS Benchmark 2.1.1."
  type        = string
}
