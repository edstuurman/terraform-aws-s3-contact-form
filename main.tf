data "aws_partition" "current" {}

locals {
  bucket_name        = var.create_bucket ? aws_s3_bucket.relay[0].id : var.s3_bucket_name
  bucket_arn         = var.create_bucket ? aws_s3_bucket.relay[0].arn : "arn:${data.aws_partition.current.partition}:s3:::${var.s3_bucket_name}"
  function_name      = "${var.name_prefix}-contact"
  log_group_name     = "/aws/lambda/${local.function_name}"
  use_cloudfront_oac = var.cloudfront_distribution_arn != null
  create_oac         = local.use_cloudfront_oac && var.create_cloudfront_oac
  enable_contact_ttl = var.contact_retention_days != null && var.contact_retention_days > 0
}

# ------------------------------------------------------------------------------
# Conditional S3 Mail Relay Bucket, Encryption, Public Access Block & Lifecycle
# ------------------------------------------------------------------------------

resource "aws_s3_bucket" "relay" {
  count = var.create_bucket ? 1 : 0

  bucket = var.s3_bucket_name
  tags   = var.tags
}

resource "aws_s3_bucket_public_access_block" "relay" {
  count = var.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.relay[0].id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "relay" {
  count = var.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.relay[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "relay" {
  count = var.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.relay[0].id

  rule {
    id     = "expire-ratelimit-locks"
    status = "Enabled"

    filter {
      prefix = var.ratelimit_prefix
    }

    expiration {
      days = var.ratelimit_retention_days
    }
  }

  dynamic "rule" {
    for_each = local.enable_contact_ttl ? [1] : []

    content {
      id     = "expire-contact-messages"
      status = "Enabled"

      filter {
        prefix = var.contact_prefix
      }

      expiration {
        days = var.contact_retention_days
      }
    }
  }
}

# ------------------------------------------------------------------------------
# Contact Lambda Package, CloudWatch Log Group & Function URL
# ------------------------------------------------------------------------------

data "archive_file" "contact_lambda" {
  type        = "zip"
  source_file = "${path.module}/lambda/index.mjs"
  output_path = "${path.module}/.build/contact-lambda.zip"
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = local.log_group_name
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_lambda_function" "contact" {
  function_name                  = local.function_name
  role                           = aws_iam_role.lambda.arn
  filename                       = data.archive_file.contact_lambda.output_path
  source_code_hash               = data.archive_file.contact_lambda.output_base64sha256
  handler                        = "index.handler"
  runtime                        = var.lambda_runtime
  architectures                  = ["arm64"]
  memory_size                    = 128
  timeout                        = 10
  reserved_concurrent_executions = var.reserved_concurrent_executions
  tags                           = var.tags

  environment {
    variables = {
      MAIL_RELAY_BUCKET         = local.bucket_name
      CONTACT_PREFIX            = var.contact_prefix
      RATELIMIT_PREFIX          = var.ratelimit_prefix
      FROM_EMAIL                = var.from_email
      TO_EMAIL                  = var.to_email
      SITE_NAME                 = var.site_name
      ALLOWED_ORIGINS           = join(",", var.allowed_origins)
      POW_SECRET                = var.pow_secret
      POW_DIFFICULTY            = tostring(var.pow_difficulty)
      MIN_SUBMIT_SECONDS        = tostring(var.min_submit_seconds)
      MAX_CHALLENGE_AGE_SECONDS = tostring(var.max_challenge_age_seconds)
      RATE_LIMIT_WINDOW_SECONDS = tostring(var.rate_limit_window_seconds)
      GLOBAL_HOURLY_LIMIT       = tostring(var.global_hourly_limit)
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda]
}

resource "aws_lambda_function_url" "contact" {
  function_name      = aws_lambda_function.contact.function_name
  authorization_type = local.use_cloudfront_oac ? "AWS_IAM" : "NONE"

  dynamic "cors" {
    for_each = !local.use_cloudfront_oac && length(var.allowed_origins) > 0 ? [1] : []

    content {
      allow_origins = var.allowed_origins
      allow_methods = ["GET", "POST"]
      allow_headers = ["content-type", "x-amz-content-sha256"]
      max_age       = 86400
    }
  }
}

# ------------------------------------------------------------------------------
# CloudFront Origin Access Control (SigV4) & Resource-Based Permissions
# ------------------------------------------------------------------------------

resource "aws_cloudfront_origin_access_control" "lambda" {
  count = local.create_oac ? 1 : 0

  name                              = "${var.name_prefix}-lambda-oac"
  description                       = "SigV4 Origin Access Control for ${local.function_name} Lambda Function URL"
  origin_access_control_origin_type = "lambda"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_lambda_permission" "cloudfront_invoke_url" {
  count = local.use_cloudfront_oac ? 1 : 0

  statement_id           = "AllowCloudFrontInvokeFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.contact.function_name
  principal              = "cloudfront.amazonaws.com"
  source_arn             = var.cloudfront_distribution_arn
  function_url_auth_type = "AWS_IAM"
}

resource "aws_lambda_permission" "cloudfront_invoke_function" {
  count = local.use_cloudfront_oac ? 1 : 0

  statement_id             = "AllowCloudFrontInvokeFunction"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.contact.function_name
  principal                = "cloudfront.amazonaws.com"
  source_arn               = var.cloudfront_distribution_arn
  invoked_via_function_url = true
}
