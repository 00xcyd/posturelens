variable "region" {
  description = "AWS region for the role."
  type        = string
  default     = "us-east-1"
}

variable "role_name" {
  description = "Name of the read-only scanner role."
  type        = string
  default     = "PostureLensReadOnly"
}

variable "trusted_principal_arn" {
  description = "IAM user or role ARN allowed to assume the scanner role."
  type        = string
}

variable "external_id" {
  description = "External ID shared with the PostureLens account form."
  type        = string
  sensitive   = true
}
