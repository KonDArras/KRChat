# The secret CloudFront sends to the Function URL (header x-origin-secret). It also sits in the
# private, encrypted state bucket (accepted). Rotate: terraform apply -replace=random_password.origin
# (requests fail for the few minutes CloudFront takes to redeploy).
resource "random_password" "origin" {
  length  = 48
  special = false
}

# SecureString under the AWS-managed key aws/ssm: free, no customer-managed KMS.
resource "aws_ssm_parameter" "origin_secret" {
  name  = "/karachat/origin-secret"
  type  = "SecureString"
  value = random_password.origin.result
}

# The session-token HMAC key and the two peppers. Same pattern as the origin secret.
# NEVER rotate or replace the peppers (pepper, rl_pepper): every stored phone and email index (HMAC) would be orphaned
# and every signup uniqueness check would break. Only session_key may be rotated (it logs everyone out).
resource "random_password" "session_key" {
  length  = 64
  special = false
}

resource "random_password" "pepper" {
  length  = 64
  special = false
}

resource "random_password" "rl_pepper" {
  length  = 64
  special = false
}

resource "aws_ssm_parameter" "session_key" {
  name  = "/karachat/session-key"
  type  = "SecureString"
  value = random_password.session_key.result
}

# Never rotate.
resource "aws_ssm_parameter" "pepper" {
  name  = "/karachat/pepper"
  type  = "SecureString"
  value = random_password.pepper.result
}

# Never rotate.
resource "aws_ssm_parameter" "rl_pepper" {
  name  = "/karachat/rl-pepper"
  type  = "SecureString"
  value = random_password.rl_pepper.result
}
