output "role_arn" {
  description = "Role ARN to paste into the PostureLens account form."
  value       = aws_iam_role.read_only.arn
}

output "external_id" {
  description = "External ID used in the trust policy."
  value       = var.external_id
  sensitive   = true
}
