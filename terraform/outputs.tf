# =============================================================================
# Outputs — Resource identifiers for downstream consumption
# =============================================================================

output "s3_bucket_arn" {
  description = "ARN of the encrypted application data S3 bucket"
  value       = aws_s3_bucket.app_data.arn
}

output "s3_bucket_name" {
  description = "Name of the application data S3 bucket"
  value       = aws_s3_bucket.app_data.id
}

output "iam_role_arn" {
  description = "ARN of the least-privilege IAM role for the application"
  value       = aws_iam_role.app_role.arn
}

output "security_group_id" {
  description = "ID of the application security group (HTTPS-only ingress)"
  value       = aws_security_group.app_sg.id
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region CloudTrail for audit logging"
  value       = aws_cloudtrail.main.arn
}

output "logging_bucket_arn" {
  description = "ARN of the S3 bucket used for access logs and CloudTrail"
  value       = aws_s3_bucket.logging.arn
}
