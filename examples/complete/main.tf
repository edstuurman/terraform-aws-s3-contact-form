provider "aws" {
  region = "ap-northeast-1"
}

variable "cloudfront_distribution_arn" {
  description = "ARN of the existing CloudFront distribution fronting the static site."
  type        = string
  default     = "arn:aws:cloudfront::123456789012:distribution/E1234567890ABC"
}

variable "pow_secret" {
  description = "HMAC-SHA256 secret for stateless PoW challenge signing (override via TF_VAR_pow_secret)."
  type        = string
  sensitive   = true
  default     = "example-only-replace-with-32-byte-secret"
}

module "contact_form" {
  source = "../.."

  name_prefix    = "example-site"
  s3_bucket_name = "example-site-contact-relay"
  create_bucket  = true

  from_email      = "noreply@example.com"
  to_email        = "contact@example.com"
  site_name       = "Example Site"
  allowed_origins = ["https://www.example.com"]

  pow_secret     = var.pow_secret
  pow_difficulty = 4

  min_submit_seconds             = 2.5
  max_challenge_age_seconds      = 900
  rate_limit_window_seconds      = 600
  global_hourly_limit            = 20
  reserved_concurrent_executions = 1

  cloudfront_distribution_arn = var.cloudfront_distribution_arn
  create_cloudfront_oac       = true

  tags = {
    Project   = "example.com"
    ManagedBy = "Terraform"
  }
}

# ------------------------------------------------------------------------------
# CloudFront Distribution Wiring (Add to your CloudFront resource)
# ------------------------------------------------------------------------------
#
# origin {
#   domain_name              = module.contact_form.lambda_function_url_domain
#   origin_id                = "ContactLambdaOrigin"
#   origin_access_control_id = module.contact_form.cloudfront_oac_id
#
#   custom_origin_config {
#     http_port              = 80
#     https_port             = 443
#     origin_protocol_policy = "https-only"
#     origin_ssl_protocols   = ["TLSv1.2"]
#   }
# }
#
# ordered_cache_behavior {
#   path_pattern           = "/api/contact"
#   target_origin_id       = "ContactLambdaOrigin"
#   viewer_protocol_policy = "redirect-to-https"
#
#   allowed_methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
#   cached_methods  = ["GET", "HEAD"]
#
#   # AWS Managed-CachingDisabled
#   cache_policy_id = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#   # AWS Managed-AllViewerExceptHostHeader (prevents Host mismatch + forwards Origin / x-amz-content-sha256)
#   origin_request_policy_id = "b689b0a8-53d0-40ab-baf2-68738e8466bc"
# }

output "lambda_function_url_domain" {
  description = "Lambda Function URL domain for the CloudFront origin."
  value       = module.contact_form.lambda_function_url_domain
}

output "cloudfront_oac_id" {
  description = "CloudFront Origin Access Control ID for the Lambda origin."
  value       = module.contact_form.cloudfront_oac_id
}

output "s3_bucket_name" {
  description = "S3 relay bucket name."
  value       = module.contact_form.s3_bucket_name
}
