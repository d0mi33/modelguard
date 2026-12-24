# -----------------------------------------------------------------------------
# s3.tf - S3 bucket for ML model storage
# -----------------------------------------------------------------------------
# In production the API and scanner pods read models from S3 instead of a
# PersistentVolumeClaim.  Versioning is on so a bad model push can be rolled
# back, and old versions expire after 30 days to limit storage costs.
# -----------------------------------------------------------------------------

locals {
  bucket_name = "${var.cluster_name}-models-${data.aws_caller_identity.current.account_id}-${var.region}"
}

resource "aws_s3_bucket" "models" {
  bucket = local.bucket_name

  # Prevent accidental destruction of the model store
  force_destroy = false

  tags = {
    Name        = local.bucket_name
    Environment = var.environment
  }
}

# --- Versioning ---

resource "aws_s3_bucket_versioning" "models" {
  bucket = aws_s3_bucket.models.id

  versioning_configuration {
    status = "Enabled"
  }
}

# --- Server-side encryption (AES256, S3-managed key) ---

resource "aws_s3_bucket_server_side_encryption_configuration" "models" {
  bucket = aws_s3_bucket.models.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

# --- Block all public access ---

resource "aws_s3_bucket_public_access_block" "models" {
  bucket = aws_s3_bucket.models.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Lifecycle rule: expire non-current versions after 30 days ---

resource "aws_s3_bucket_lifecycle_configuration" "models" {
  bucket = aws_s3_bucket.models.id

  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    # Also clean up incomplete multipart uploads after 7 days
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}
