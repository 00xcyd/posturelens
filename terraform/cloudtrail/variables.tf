variable "region" {
  description = "Region for the trail and bucket."
  type        = string
  default     = "us-east-1"
}

variable "trail_name" {
  description = "CloudTrail trail name."
  type        = string
  default     = "l2c-management-trail"
}

variable "bucket_suffix" {
  description = "Short unique suffix for the log bucket."
  type        = string
}
