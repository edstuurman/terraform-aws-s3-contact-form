# terraform-aws-s3-contact-form

[![Terraform >= 1.10](https://img.shields.io/badge/Terraform-%3E%3D%201.10-7b42bc?style=for-the-badge&logo=terraform&logoColor=white&labelColor=111827)](https://developer.hashicorp.com/terraform)
[![AWS Provider ~> 6.0](https://img.shields.io/badge/AWS_Provider-~%3E%206.0-ff9900?style=for-the-badge&logo=amazonwebservices&logoColor=white&labelColor=111827)](https://registry.terraform.io/providers/hashicorp/aws/latest)
[![Node.js 22.x](https://img.shields.io/badge/Node.js-22.x-339933?style=for-the-badge&logo=nodedotjs&logoColor=white&labelColor=111827)](https://nodejs.org/)
[![MIT License](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge&labelColor=111827)](./LICENSE)
[![CI](https://github.com/edstuurman/terraform-aws-s3-contact-form/actions/workflows/ci.yml/badge.svg)](https://github.com/edstuurman/terraform-aws-s3-contact-form/actions/workflows/ci.yml)

Terraform module and zero-dependency Node.js 22 + WebCrypto toolkit for a serverless, zero-SaaS static site contact form pipeline backed by **CloudFront SigV4 Origin Access Control (OAC)**, **AWS Lambda Function URLs**, **stateless HMAC proof-of-work**, **S3 `IfNoneMatch: "*"` conditional rate-limit locks**, and **RFC 5322 `.eml` delivery to S3**.

## Key Capabilities

- **Zero SMTP & Zero SES Reputation Risk**: Writes sanitized RFC 5322 `.eml` files directly into an S3 mail relay bucket (`contact/*.eml`) instead of calling `ses:SendEmail`—keeping automated spam floods completely isolated from your outbound SES reputation.
- **Zero-Database Spam & Rate Limiting**:
  - **Stateless WebCrypto Proof-of-Work**: `GET` issues an IP-bound `HMAC-SHA256` signed puzzle; the bundled [`client/contact-pow.js`](./client/contact-pow.js) helper fetches on `focusin` (`0ms` initial page load overhead) and solves via native browser `crypto.subtle` while the visitor types.
  - **Minimum Typing Cadence & Replay Window**: Rejects instant bot posts (`< min_submit_seconds`) and expired challenges (`> max_challenge_age_seconds`).
  - **Single-MicroVM In-RAM Guard + S3 Atomic Locks**: `reserved_concurrent_executions = 1` funnels warm requests through one Node.js microVM for an in-RAM per-IP cooldown + global hourly circuit breaker, backed by cold-start-proof S3 conditional writes (`PutObject` with `IfNoneMatch: "*"` under `ratelimit/`).
  - **Silent `_gotcha` Honeypot & Origin Checks**: Returns decoy `200 OK` responses with zero S3 writes when `_gotcha` is filled, and enforces `Origin` and `Sec-Fetch-Site` checks.
- **Write-Only Least-Privilege IAM**: The Lambda execution role receives only CloudWatch Log stream writes and `s3:PutObject` scoped strictly to `contact/*` and `ratelimit/*`—zero `s3:GetObject`, zero `s3:ListBucket`, and zero `ses:*`.
- **CloudFront SigV4 OAC Ready**: Provisions an `AWS_IAM` Lambda Function URL, `lambda` SigV4 CloudFront Origin Access Control, and both required `aws_lambda_permission` statements (`lambda:InvokeFunctionUrl` + `lambda:InvokeFunction` with `invoked_via_function_url = true`) when `cloudfront_distribution_arn` is provided.

## Architecture

```text
  Visitor Browser (client/contact-pow.js)
   │  1. focusin ──► GET /api/contact (HMAC-signed challenge)
   │  2. WebCrypto SHA-256 solve while typing (~100ms, 0 KB 3rd-party JS)
   │  3. Submit  ──► POST /api/contact (+ x-amz-content-sha256)
   ▼
  Amazon CloudFront (/api/contact behavior)
   │  • Managed-CachingDisabled + Managed-AllViewerExceptHostHeader
   │  • SigV4 OAC (origin_access_control_origin_type = "lambda")
   ▼
  AWS Lambda Function URL (Node.js 22 arm64, ReservedConcurrency = 1)
   │  • Origin / Sec-Fetch-Site + honeypot (_gotcha) + HMAC + PoW check
   │  • In-RAM IP & global hourly circuit breaker
   ├─► PutObject ratelimit/<bucket>-<ipHash>.lock (IfNoneMatch: "*")
   └─► PutObject contact/<timestamp>-<uuid>.eml   (RFC 5322 message)
   ▼
  Amazon S3 Mail Relay Bucket (SSE-S3, Public Access Blocked, Lifecycle)
   │  • 1-day lifecycle purge on ratelimit/*
   │  • Optional lifecycle purge on contact/*
   └─► Downstream S3 Puller (e.g., outbound-only homelab worker -> LMTP/IMAP)
```

## Usage

### CloudFront OAC Setup (Recommended)

```hcl
module "contact_form" {
  source  = "edstuurman/s3-contact-form/aws"
  version = "~> 1.0"

  name_prefix    = "example-site"
  s3_bucket_name = "example-site-contact-relay"
  create_bucket  = true

  from_email      = "noreply@example.com"
  to_email        = "contact@example.com"
  site_name       = "Example Site"
  allowed_origins = ["https://www.example.com"]
  pow_secret      = var.pow_secret # >= 16-char secret from TF_VAR_pow_secret / SSM

  cloudfront_distribution_arn = module.mrap_static_site.cloudfront_distribution_arn
}
```

Add the Lambda Function URL origin and `/api/contact` cache behavior to your CloudFront distribution:

```hcl
origin {
  domain_name              = module.contact_form.lambda_function_url_domain
  origin_id                = "ContactLambdaOrigin"
  origin_access_control_id = module.contact_form.cloudfront_oac_id

  custom_origin_config {
    http_port              = 80
    https_port             = 443
    origin_protocol_policy = "https-only"
    origin_ssl_protocols   = ["TLSv1.2"]
  }
}

ordered_cache_behavior {
  path_pattern           = "/api/contact"
  target_origin_id       = "ContactLambdaOrigin"
  viewer_protocol_policy = "redirect-to-https"

  allowed_methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
  cached_methods  = ["GET", "HEAD"]

  cache_policy_id          = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad" # Managed-CachingDisabled
  origin_request_policy_id = "b689b0a8-53d0-40ab-baf2-68738e8466bc" # Managed-AllViewerExceptHostHeader
}
```

### Browser Client Integration

Copy or import [`client/contact-pow.js`](./client/contact-pow.js) into your static site frontend:

```html
<form id="contact-form">
  <input type="text" name="name" required />
  <input type="email" name="email" required />
  <input type="text" name="subject" />
  <textarea name="message" required></textarea>
  <input type="text" name="_gotcha" tabindex="-1" autocomplete="off" hidden />
  <button type="submit">Send</button>
</form>

<script type="module">
  import { attachContactForm } from "/assets/contact-pow.js";

  attachContactForm({
    form: document.getElementById("contact-form"),
    endpoint: "/api/contact",
    onStatus: ({ state, error }) => {
      console.log(state, error ?? "");
    },
  });
</script>
```

> **Note on `POST` + CloudFront OAC**: CloudFront OAC SigV4 signing requires the `x-amz-content-sha256` payload digest header on `POST` requests to `AWS_IAM` Lambda Function URLs. `attachContactForm` computes this hash automatically using `crypto.subtle` (`includeContentSha256: true` by default), eliminating the need for a `Lambda@Edge` origin-request signer.

### Attaching to an Existing S3 Relay Bucket

Set `create_bucket = false` and pass your existing bucket name in `s3_bucket_name`. Be sure your existing bucket includes a 1-day expiration lifecycle rule on `ratelimit_prefix` so zero-byte lock files are purged automatically.

See [`examples/complete`](./examples/complete) for a full module configuration.

## Testing

The Lambda handler uses dependency injection (`createHandler`) and lazy-loads `@aws-sdk/client-s3` only in production (where it is preinstalled in the AWS Node.js 22 runtime), allowing the entire test suite to run locally with zero `npm install`:

```bash
node --test tests/lambda.test.mjs
```

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| :--- | :--- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | `>= 1.10.0` |
| <a name="requirement_archive"></a> [archive](#requirement\_archive) | `~> 2.7` |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | `~> 6.0` |

## Providers

| Name | Version |
| :--- | :--- |
| <a name="provider_archive"></a> [archive](#provider\_archive) | `~> 2.7` |
| <a name="provider_aws"></a> [aws](#provider\_aws) | `~> 6.0` |

## Inputs

| Name | Description | Type | Default | Required |
| :--- | :--- | :--- | :--- | :---: |
| <a name="input_name_prefix"></a> [name\_prefix](#input\_name\_prefix) | Short lowercase naming prefix applied to resources created by this module (e.g. `"static-site-contact"`). | `string` | n/a | yes |
| <a name="input_s3_bucket_name"></a> [s3\_bucket\_name](#input\_s3\_bucket\_name) | Name of the S3 bucket that stores contact `.eml` payloads and rate-limit lock objects. | `string` | n/a | yes |
| <a name="input_from_email"></a> [from\_email](#input\_from\_email) | Internal sender address written to the RFC 5322 `From` header (e.g. `"noreply@example.com"`). | `string` | n/a | yes |
| <a name="input_to_email"></a> [to\_email](#input\_to\_email) | Destination inbox address written to the RFC 5322 `To` header (e.g. `"contact@example.com"`). | `string` | n/a | yes |
| <a name="input_site_name"></a> [site\_name](#input\_site\_name) | Human-readable site label included in the `From` display name, default `Subject`, and `X-Contact-Site` header. | `string` | n/a | yes |
| <a name="input_allowed_origins"></a> [allowed\_origins](#input\_allowed\_origins) | List of allowed `Origin` header values for `POST` requests (e.g. `["https://www.example.com"]`). | `list(string)` | n/a | yes |
| <a name="input_pow_secret"></a> [pow\_secret](#input\_pow\_secret) | HMAC-SHA256 secret used to sign stateless proof-of-work challenges and hash viewer IPs (minimum 16 characters). | `string` | n/a | yes |
| <a name="input_create_bucket"></a> [create\_bucket](#input\_create\_bucket) | Whether to provision and configure the S3 relay bucket. Set to `false` to write into an existing mail relay bucket. | `bool` | `true` | no |
| <a name="input_contact_prefix"></a> [contact\_prefix](#input\_contact\_prefix) | S3 object key prefix where RFC 5322 `.eml` contact submissions are written. | `string` | `"contact/"` | no |
| <a name="input_ratelimit_prefix"></a> [ratelimit\_prefix](#input\_ratelimit\_prefix) | S3 object key prefix used for zero-byte conditional-write rate-limit lock objects. | `string` | `"ratelimit/"` | no |
| <a name="input_contact_retention_days"></a> [contact\_retention\_days](#input\_contact\_retention\_days) | Days after which objects under `contact_prefix` expire when `create_bucket` is `true` (`0` or `null` disables expiration). | `number` | `7` | no |
| <a name="input_ratelimit_retention_days"></a> [ratelimit\_retention\_days](#input\_ratelimit\_retention\_days) | Days after which lock objects under `ratelimit_prefix` expire when `create_bucket` is `true`. | `number` | `1` | no |
| <a name="input_pow_difficulty"></a> [pow\_difficulty](#input\_pow\_difficulty) | Number of leading hexadecimal zero characters required in SHA-256 proof-of-work digests (`1`–`6`). | `number` | `4` | no |
| <a name="input_min_submit_seconds"></a> [min\_submit\_seconds](#input\_min\_submit\_seconds) | Minimum elapsed seconds between challenge issuance (`GET`) and submission (`POST`). | `number` | `2.5` | no |
| <a name="input_max_challenge_age_seconds"></a> [max\_challenge\_age\_seconds](#input\_max\_challenge\_age\_seconds) | Maximum age in seconds for which a signed proof-of-work challenge remains valid. | `number` | `900` | no |
| <a name="input_rate_limit_window_seconds"></a> [rate\_limit\_window\_seconds](#input\_rate\_limit\_window\_seconds) | Per-IP submission cooldown window in seconds enforced via S3 `IfNoneMatch` atomic locks and in-RAM caching. | `number` | `600` | no |
| <a name="input_global_hourly_limit"></a> [global\_hourly\_limit](#input\_global\_hourly\_limit) | Maximum total contact submissions accepted across all IPs per hour by the in-RAM circuit breaker. | `number` | `20` | no |
| <a name="input_reserved_concurrent_executions"></a> [reserved\_concurrent\_executions](#input\_reserved\_concurrent\_executions) | Reserved concurrency limit for the contact Lambda function (`1` keeps warm state in a single microVM). | `number` | `1` | no |
| <a name="input_cloudfront_distribution_arn"></a> [cloudfront\_distribution\_arn](#input\_cloudfront\_distribution\_arn) | ARN of the CloudFront distribution fronting the Lambda Function URL (`AWS_IAM` + OAC when set; `NONE` when `null`). | `string` | `null` | no |
| <a name="input_create_cloudfront_oac"></a> [create\_cloudfront\_oac](#input\_create\_cloudfront\_oac) | Whether to create a CloudFront Origin Access Control (`sigv4` for `lambda`) when `cloudfront_distribution_arn` is provided. | `bool` | `true` | no |
| <a name="input_lambda_runtime"></a> [lambda\_runtime](#input\_lambda\_runtime) | AWS Lambda Node.js runtime identifier. | `string` | `"nodejs22.x"` | no |
| <a name="input_tags"></a> [tags](#input\_tags) | Map of tags applied to all taggable AWS resources created by this module. | `map(string)` | `{}` | no |

## Outputs

| Name | Description |
| :--- | :--- |
| <a name="output_lambda_function_arn"></a> [lambda\_function\_arn](#output\_lambda\_function\_arn) | ARN of the contact form Lambda function. |
| <a name="output_lambda_function_name"></a> [lambda\_function\_name](#output\_lambda\_function\_name) | Name of the contact form Lambda function. |
| <a name="output_lambda_function_url"></a> [lambda\_function\_url](#output\_lambda\_function\_url) | Full HTTPS URL of the contact Lambda Function URL. |
| <a name="output_lambda_function_url_domain"></a> [lambda\_function\_url\_domain](#output\_lambda\_function\_url\_domain) | Domain name of the contact Lambda Function URL without scheme or trailing slash, ready for CloudFront origin `domain_name`. |
| <a name="output_cloudfront_oac_id"></a> [cloudfront\_oac\_id](#output\_cloudfront\_oac\_id) | ID of the SigV4 CloudFront Origin Access Control for the Lambda Function URL, or `null` if not created. |
| <a name="output_s3_bucket_name"></a> [s3\_bucket\_name](#output\_s3\_bucket\_name) | Name of the S3 bucket receiving contact `.eml` payloads and rate-limit lock files. |
| <a name="output_s3_bucket_arn"></a> [s3\_bucket\_arn](#output\_s3\_bucket\_arn) | ARN of the S3 bucket receiving contact `.eml` payloads and rate-limit lock files. |
<!-- END_TF_DOCS -->

## Architecture Background

Originally designed for the zero-port static site + S3 mail relay architecture described in [Retiring Formspree: A Planned Zero-Port Contact Pipeline with Lambda, S3 & Stalwart](https://www.stuurman.com/blog/2026-11-10-retiring-formspree-zero-port-contact-lambda-s3-stalwart/).

## License

MIT License — see [LICENSE](./LICENSE) for details.
