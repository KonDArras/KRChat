# Stored data: the DynamoDB table and the blobs bucket. Both survive a mistaken destroy.

# 30-day retention, place 1 of 3: DynamoDB TTL on expiresAt. Provisioned 25/25 is always-free; PITR off.
resource "aws_dynamodb_table" "main" {
  name           = "karachat"
  billing_mode   = "PROVISIONED"
  read_capacity  = 25
  write_capacity = 25
  hash_key       = "pk"
  range_key      = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  ttl {
    attribute_name = "expiresAt"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = false
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket" "blobs" {
  bucket = "karachat-blobs-000000000000"

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "blobs" {
  bucket                  = aws_s3_bucket.blobs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "blobs" {
  bucket = aws_s3_bucket.blobs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# 30-day retention, place 2 of 3: S3 lifecycle. No versioning (a version would outlive the expiry).
resource "aws_s3_bucket_lifecycle_configuration" "blobs" {
  bucket = aws_s3_bucket.blobs.id

  rule {
    id     = "expire-30d"
    status = "Enabled"

    filter {}

    expiration {
      days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }

  # History bundles are written up to a day after the day they hold, and S3 expires up to a day late, so they go
  # after 28 days.
  # When two rules overlap, S3 applies the shorter expiration.
  rule {
    id     = "expire-arc-28d"
    status = "Enabled"

    filter {
      prefix = "arc/"
    }

    expiration {
      days = 28
    }
  }

  # Attachments are written on their fid's day; S3 rounds expiry up to the next UTC midnight, so 29 days ends within 30
  # (I43). blob/get refuses fids older than 29 days.
  rule {
    id     = "expire-f-29d"
    status = "Enabled"

    filter {
      prefix = "f/"
    }

    expiration {
      days = 29
    }
  }
}

resource "aws_s3_bucket_cors_configuration" "blobs" {
  bucket = aws_s3_bucket.blobs.id

  cors_rule {
    allowed_methods = ["GET", "PUT"]
    allowed_origins = ["https://${var.domain_name}"]
    allowed_headers = ["*"] # justified: CORS request headers on a bucket restricted to the app origin and presigned URLs
    max_age_seconds = 3000
  }
}

# Every bucket refuses plain HTTP. The site bucket adds its CloudFront statement in frontend.tf.
data "aws_iam_policy_document" "tls_only" {
  for_each = {
    blobs = aws_s3_bucket.blobs.arn
    site  = aws_s3_bucket.site.arn
  }

  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"] # justified: a Deny on all S3 actions, only when the request is not TLS
    resources = [
      each.value,
      "${each.value}/*",
    ]

    principals {
      type        = "*"   # justified: a Deny applies to everyone
      identifiers = ["*"] # justified: a Deny applies to everyone
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "blobs" {
  bucket = aws_s3_bucket.blobs.id
  policy = data.aws_iam_policy_document.tls_only["blobs"].json
}
