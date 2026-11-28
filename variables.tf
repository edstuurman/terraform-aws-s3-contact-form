variable "name_prefix" {
  description = "Short lowercase naming prefix applied to resources created by this module (e.g. \"static-site-contact\")."
  type        = string

  validation {
    condition     = length(var.name_prefix) >= 2 && length(var.name_prefix) <= 40 && can(regex("^[a-z0-9][a-z0-9-]*[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 2–40 characters of lowercase letters, numbers, and hyphens, starting and ending with an alphanumeric character."
  }
}

variable "s3_bucket_name" {
  description = "Name of the S3 bucket that stores contact .eml payloads and rate-limit lock objects. Created when create_bucket is true."
  type        = string

  validation {
    condition     = length(var.s3_bucket_name) >= 3 && length(var.s3_bucket_name) <= 63 && can(regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.s3_bucket_name))
    error_message = "s3_bucket_name must be a valid S3 bucket name (3–63 lowercase alphanumeric characters, dots, or hyphens)."
  }
}

variable "create_bucket" {
  description = "Whether to provision and configure the S3 relay bucket. Set to false to write into an existing mail relay bucket."
  type        = bool
  default     = true
}

variable "contact_prefix" {
  description = "S3 object key prefix where RFC 5322 .eml contact submissions are written (must end with '/')."
  type        = string
  default     = "contact/"

  validation {
    condition     = length(var.contact_prefix) > 0 && endswith(var.contact_prefix, "/") && !startswith(var.contact_prefix, "/")
    error_message = "contact_prefix must be a non-empty relative prefix ending with '/' and must not start with '/'."
  }
}

variable "ratelimit_prefix" {
  description = "S3 object key prefix used for zero-byte conditional-write rate-limit lock objects (must end with '/')."
  type        = string
  default     = "ratelimit/"

  validation {
    condition     = length(var.ratelimit_prefix) > 0 && endswith(var.ratelimit_prefix, "/") && !startswith(var.ratelimit_prefix, "/") && var.ratelimit_prefix != var.contact_prefix
    error_message = "ratelimit_prefix must be a non-empty relative prefix ending with '/', must not start with '/', and must differ from contact_prefix."
  }
}

variable "contact_retention_days" {
  description = "Number of days after which objects under contact_prefix expire when create_bucket is true. Set to 0 or null to disable expiration."
  type        = number
  default     = 7

  validation {
    condition     = var.contact_retention_days == null || (var.contact_retention_days >= 0 && floor(var.contact_retention_days) == var.contact_retention_days)
    error_message = "contact_retention_days must be null or a non-negative integer."
  }
}

variable "ratelimit_retention_days" {
  description = "Number of days after which lock objects under ratelimit_prefix expire when create_bucket is true."
  type        = number
  default     = 1

  validation {
    condition     = var.ratelimit_retention_days >= 1 && floor(var.ratelimit_retention_days) == var.ratelimit_retention_days
    error_message = "ratelimit_retention_days must be an integer greater than or equal to 1."
  }
}

variable "from_email" {
  description = "Internal sender address written to the RFC 5322 From header (e.g. \"noreply@example.com\")."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s\\r\\n]+@[^@\\s\\r\\n]+\\.[^@\\s\\r\\n]+$", var.from_email))
    error_message = "from_email must be a valid email address without whitespace or control characters."
  }
}

variable "to_email" {
  description = "Destination inbox address written to the RFC 5322 To header (e.g. \"contact@example.com\")."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s\\r\\n]+@[^@\\s\\r\\n]+\\.[^@\\s\\r\\n]+$", var.to_email))
    error_message = "to_email must be a valid email address without whitespace or control characters."
  }
}

variable "site_name" {
  description = "Human-readable site label included in the From display name, default Subject, and X-Contact-Site header."
  type        = string

  validation {
    condition     = length(trimspace(var.site_name)) > 0 && !can(regex("[\\r\\n]", var.site_name))
    error_message = "site_name must be non-empty and must not contain newline characters."
  }
}

variable "allowed_origins" {
  description = "List of allowed Origin header values for POST requests (e.g. [\"https://www.example.com\"])."
  type        = list(string)

  validation {
    condition     = alltrue([for o in var.allowed_origins : can(regex("^https?://[^/\\s]+$", o))])
    error_message = "Each entry in allowed_origins must be a scheme + host origin without a trailing slash (e.g. \"https://www.example.com\")."
  }
}

variable "pow_secret" {
  description = "HMAC-SHA256 secret used to sign stateless proof-of-work challenges and hash viewer IPs (minimum 16 characters)."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.pow_secret) >= 16
    error_message = "pow_secret must be at least 16 characters long."
  }
}

variable "pow_difficulty" {
  description = "Number of leading hexadecimal zero characters required in SHA-256 proof-of-work digests (1–6)."
  type        = number
  default     = 4

  validation {
    condition     = var.pow_difficulty >= 1 && var.pow_difficulty <= 6 && floor(var.pow_difficulty) == var.pow_difficulty
    error_message = "pow_difficulty must be an integer between 1 and 6."
  }
}

variable "min_submit_seconds" {
  description = "Minimum elapsed seconds between challenge issuance (GET) and submission (POST) to deter automated instant posts."
  type        = number
  default     = 2.5

  validation {
    condition     = var.min_submit_seconds >= 0 && var.min_submit_seconds <= 300
    error_message = "min_submit_seconds must be between 0 and 300."
  }
}

variable "max_challenge_age_seconds" {
  description = "Maximum age in seconds for which a signed proof-of-work challenge remains valid."
  type        = number
  default     = 900

  validation {
    condition     = var.max_challenge_age_seconds >= 30 && var.max_challenge_age_seconds <= 86400
    error_message = "max_challenge_age_seconds must be between 30 and 86400."
  }
}

variable "rate_limit_window_seconds" {
  description = "Per-IP submission cooldown window in seconds enforced via S3 IfNoneMatch atomic lock objects and in-RAM caching."
  type        = number
  default     = 600

  validation {
    condition     = var.rate_limit_window_seconds >= 60 && floor(var.rate_limit_window_seconds) == var.rate_limit_window_seconds
    error_message = "rate_limit_window_seconds must be an integer greater than or equal to 60."
  }
}

variable "global_hourly_limit" {
  description = "Maximum total contact submissions accepted across all IPs per hour by the in-RAM circuit breaker."
  type        = number
  default     = 20

  validation {
    condition     = var.global_hourly_limit >= 1 && floor(var.global_hourly_limit) == var.global_hourly_limit
    error_message = "global_hourly_limit must be an integer greater than or equal to 1."
  }
}

variable "reserved_concurrent_executions" {
  description = "Reserved concurrency limit for the contact Lambda function. Defaults to 1 so all warm requests share one in-memory rate-limit Map."
  type        = number
  default     = 1

  validation {
    condition     = var.reserved_concurrent_executions >= -1 && floor(var.reserved_concurrent_executions) == var.reserved_concurrent_executions
    error_message = "reserved_concurrent_executions must be -1 (unreserved) or a non-negative integer."
  }
}

variable "cloudfront_distribution_arn" {
  description = "ARN of the CloudFront distribution fronting the Lambda Function URL. When set, Function URL auth uses AWS_IAM and resource policies restrict access to this distribution."
  type        = string
  default     = null

  validation {
    condition     = var.cloudfront_distribution_arn == null || can(regex("^arn:aws[a-z-]*:cloudfront::[0-9]{12}:distribution/[A-Z0-9]+$", var.cloudfront_distribution_arn))
    error_message = "cloudfront_distribution_arn must be null or a valid CloudFront distribution ARN (arn:aws:cloudfront::<account-id>:distribution/<id>)."
  }
}

variable "create_cloudfront_oac" {
  description = "Whether to create a CloudFront Origin Access Control (SigV4 for lambda) when cloudfront_distribution_arn is provided."
  type        = bool
  default     = true
}

variable "lambda_runtime" {
  description = "AWS Lambda Node.js runtime identifier."
  type        = string
  default     = "nodejs22.x"

  validation {
    condition     = can(regex("^nodejs(20|22|24)\\.x$", var.lambda_runtime))
    error_message = "lambda_runtime must be a supported Node.js ESM runtime (nodejs20.x, nodejs22.x, or nodejs24.x)."
  }
}

variable "tags" {
  description = "Map of tags applied to all taggable AWS resources created by this module."
  type        = map(string)
  default     = {}
}
