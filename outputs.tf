output "lambda_function_arn" {
  description = "ARN of the contact form Lambda function."
  value       = aws_lambda_function.contact.arn
}

output "lambda_function_name" {
  description = "Name of the contact form Lambda function."
  value       = aws_lambda_function.contact.function_name
}

output "lambda_function_url" {
  description = "Full HTTPS URL of the contact Lambda Function URL."
  value       = aws_lambda_function_url.contact.function_url
}

output "lambda_function_url_domain" {
  description = "Domain name of the contact Lambda Function URL without scheme or trailing slash, ready for CloudFront origin domain_name."
  value       = trimsuffix(trimprefix(aws_lambda_function_url.contact.function_url, "https://"), "/")
}

output "cloudfront_oac_id" {
  description = "ID of the SigV4 CloudFront Origin Access Control for the Lambda Function URL, or null if not created."
  value       = local.create_oac ? aws_cloudfront_origin_access_control.lambda[0].id : null
}

output "s3_bucket_name" {
  description = "Name of the S3 bucket receiving contact .eml payloads and rate-limit lock files."
  value       = local.bucket_name
}

output "s3_bucket_arn" {
  description = "ARN of the S3 bucket receiving contact .eml payloads and rate-limit lock files."
  value       = local.bucket_arn
}
