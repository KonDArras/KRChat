# The API: Lambda Function URLs behind CloudFront /api/*. No API Gateway.
# One role, one log group (14-day retention, I4), one Function URL per Lambda. Reserved concurrency totals 9 (I23);
# new accounts have a low limit.

data "aws_caller_identity" "me" {}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

locals {
  account_id = data.aws_caller_identity.me.account_id
  # Env of the three account Lambdas: parameter NAMES (never the values), table, WebAuthn identity.
  # account and admin get session_env: no public routes and no email or phone hashing, so no peppers (I11).
  # auth gets shared_env, which adds them.
  session_env = {
    ORIGIN_SECRET_PARAM = aws_ssm_parameter.origin_secret.name
    SESSION_KEY_PARAM   = aws_ssm_parameter.session_key.name
    TABLE_NAME          = aws_dynamodb_table.main.name
    RP_ID               = var.domain_name
    APP_ORIGIN          = "https://${var.domain_name}"
  }
  shared_env = merge(local.session_env, {
    PEPPER_PARAM    = aws_ssm_parameter.pepper.name
    RL_PEPPER_PARAM = aws_ssm_parameter.rl_pepper.name
  })
  table_actions = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:ConditionCheckItem"]
}

# hello reads the origin secret and writes its own logs.
resource "aws_cloudwatch_log_group" "hello" {
  name              = "/aws/lambda/karachat-hello"
  retention_in_days = 14
}

resource "aws_iam_role" "hello" {
  name               = "karachat-hello"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "hello" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.hello.arn}:*"]
  }

  statement {
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.origin_secret.arn]
  }
}

resource "aws_iam_role_policy" "hello" {
  name   = "karachat-hello"
  role   = aws_iam_role.hello.id
  policy = data.aws_iam_policy_document.hello.json
}

data "archive_file" "hello" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/hello.mjs"
  output_path = "${path.module}/generated/hello.zip"
}

resource "aws_lambda_function" "hello" {
  function_name = "karachat-hello"
  role          = aws_iam_role.hello.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "hello.handler"
  memory_size   = 256
  timeout       = 10

  reserved_concurrent_executions = 1

  filename         = data.archive_file.hello.output_path
  source_code_hash = data.archive_file.hello.output_base64sha256

  environment {
    variables = {
      ORIGIN_SECRET_PARAM = aws_ssm_parameter.origin_secret.name # the path, not the secret
      BUILD_ID            = var.build_id
    }
  }

  depends_on = [aws_cloudwatch_log_group.hello, aws_iam_role_policy.hello]
}

# Auth NONE: the secret header from CloudFront is the lock; wrap() answers 403 without it.
resource "aws_lambda_function_url" "hello" {
  function_name      = aws_lambda_function.hello.function_name
  authorization_type = "NONE"

  # The provider adds FunctionURLAllowPublicAccess itself when it creates the URL and skips it if it exists.
  # Our permissions go first, or the two race (409).
  depends_on = [aws_lambda_permission.hello_url, aws_lambda_permission.hello_invoke]
}

resource "aws_lambda_permission" "hello_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  function_name          = aws_lambda_function.hello.function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*" # justified: a NONE-auth Function URL is public by design; wrap() checks x-origin-secret
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "hello_invoke" {
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  function_name            = aws_lambda_function.hello.function_name
  action                   = "lambda:InvokeFunction"
  principal                = "*" # justified: same as above, required for NONE-auth Function URLs since 2025
  invoked_via_function_url = true
}

# auth: table, its four parameters and mail (SES). The ARN form of the SES statement is checked
# with the IAM policy simulator at deploy.
resource "aws_cloudwatch_log_group" "auth" {
  name              = "/aws/lambda/karachat-auth"
  retention_in_days = 14
}

resource "aws_iam_role" "auth" {
  name               = "karachat-auth"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "auth" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.auth.arn}:*"]
  }

  statement {
    actions = ["ssm:GetParameter"]
    resources = [
      aws_ssm_parameter.origin_secret.arn,
      aws_ssm_parameter.session_key.arn,
      aws_ssm_parameter.pepper.arn,
      aws_ssm_parameter.rl_pepper.arn,
    ]
  }

  statement {
    actions   = local.table_actions
    resources = [aws_dynamodb_table.main.arn]
  }

  statement {
    actions   = ["ses:SendEmail"]
    resources = [aws_sesv2_email_identity.app.arn]
  }

  # Closing revoked devices' WebSockets (I31).
  statement {
    actions   = ["execute-api:ManageConnections"]
    resources = [local.ws_connections_arn]
  }
}

resource "aws_iam_role_policy" "auth" {
  name   = "karachat-auth"
  role   = aws_iam_role.auth.id
  policy = data.aws_iam_policy_document.auth.json
}

data "archive_file" "auth" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/auth.mjs"
  output_path = "${path.module}/generated/auth.zip"
}

resource "aws_lambda_function" "auth" {
  function_name = "karachat-auth"
  role          = aws_iam_role.auth.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "auth.handler"
  memory_size   = 256
  timeout       = 10

  reserved_concurrent_executions = 3

  filename         = data.archive_file.auth.output_path
  source_code_hash = data.archive_file.auth.output_base64sha256

  environment {
    variables = merge(local.shared_env, local.ws_mgmt_env, {
      MAIL_FROM = "noreply@${var.domain_name}"
      BUILD_ID  = var.build_id
    })
  }

  depends_on = [aws_cloudwatch_log_group.auth, aws_iam_role_policy.auth]
}

# Auth NONE: the secret header from CloudFront is the lock; wrap() answers 403 without it.
resource "aws_lambda_function_url" "auth" {
  function_name      = aws_lambda_function.auth.function_name
  authorization_type = "NONE"

  # The provider adds FunctionURLAllowPublicAccess itself when it creates the URL and skips it if it exists.
  # Our permissions go first, or the two race (409).
  depends_on = [aws_lambda_permission.auth_url, aws_lambda_permission.auth_invoke]
}

resource "aws_lambda_permission" "auth_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  function_name          = aws_lambda_function.auth.function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*" # justified: a NONE-auth Function URL is public by design; wrap() checks x-origin-secret
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "auth_invoke" {
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  function_name            = aws_lambda_function.auth.function_name
  action                   = "lambda:InvokeFunction"
  principal                = "*" # justified: same as above, required for NONE-auth Function URLs since 2025
  invoked_via_function_url = true
}

# account: table, its parameters, the blobs bucket (arc/ and f/) and the unfurl Lambda.
resource "aws_cloudwatch_log_group" "account" {
  name              = "/aws/lambda/karachat-account"
  retention_in_days = 14
}

resource "aws_iam_role" "account" {
  name               = "karachat-account"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "account" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.account.arn}:*"]
  }

  statement {
    actions = ["ssm:GetParameter"]
    resources = [
      aws_ssm_parameter.origin_secret.arn,
      aws_ssm_parameter.session_key.arn,
      aws_ssm_parameter.vapid.arn,
      aws_ssm_parameter.turn.arn,
    ]
  }

  statement {
    actions   = local.table_actions
    resources = [aws_dynamodb_table.main.arn]
  }

  statement {
    actions   = ["execute-api:ManageConnections"]
    resources = [local.ws_connections_arn]
  }

  # History bundles: objects under arc/ only.
  statement {
    actions   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"]
    resources = ["${aws_s3_bucket.blobs.arn}/arc/*"]
  }

  # Attachments (I43): uploads by presigned PUT (signed with this role) and ranged reads. No delete, no list.
  statement {
    actions   = ["s3:PutObject", "s3:GetObject"]
    resources = ["${aws_s3_bucket.blobs.arn}/f/*"]
  }

  # Link previews (I8): the private unfurl Lambda, and nothing else.
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.unfurl.arn]
  }

  statement {
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.blobs.arn]

    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["arc/*"]
    }
  }
}

resource "aws_iam_role_policy" "account" {
  name   = "karachat-account"
  role   = aws_iam_role.account.id
  policy = data.aws_iam_policy_document.account.json
}

data "archive_file" "account" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/account.mjs"
  output_path = "${path.module}/generated/account.zip"
}

resource "aws_lambda_function" "account" {
  function_name = "karachat-account"
  role          = aws_iam_role.account.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "account.handler"
  memory_size   = 256
  timeout       = 15 # unfurl waits for the preview Lambda (up to 10 s)

  reserved_concurrent_executions = 4

  filename         = data.archive_file.account.output_path
  source_code_hash = data.archive_file.account.output_base64sha256

  environment {
    variables = merge(local.session_env, local.ws_mgmt_env, { VAPID_KEY_PARAM = aws_ssm_parameter.vapid.name, TURN_PARAM = aws_ssm_parameter.turn.name, BLOBS_BUCKET = aws_s3_bucket.blobs.bucket, UNFURL_FN = aws_lambda_function.unfurl.function_name })
  }

  depends_on = [aws_cloudwatch_log_group.account, aws_iam_role_policy.account]
}

# Auth NONE: the secret header from CloudFront is the lock; wrap() answers 403 without it.
resource "aws_lambda_function_url" "account" {
  function_name      = aws_lambda_function.account.function_name
  authorization_type = "NONE"

  # The provider adds FunctionURLAllowPublicAccess itself when it creates the URL and skips it if it exists.
  # Our permissions go first, or the two race (409).
  depends_on = [aws_lambda_permission.account_url, aws_lambda_permission.account_invoke]
}

resource "aws_lambda_permission" "account_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  function_name          = aws_lambda_function.account.function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*" # justified: a NONE-auth Function URL is public by design; wrap() checks x-origin-secret
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "account_invoke" {
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  function_name            = aws_lambda_function.account.function_name
  action                   = "lambda:InvokeFunction"
  principal                = "*" # justified: same as above, required for NONE-auth Function URLs since 2025
  invoked_via_function_url = true
}

# admin: table and its four parameters.
resource "aws_cloudwatch_log_group" "admin" {
  name              = "/aws/lambda/karachat-admin"
  retention_in_days = 14
}

resource "aws_iam_role" "admin" {
  name               = "karachat-admin"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.admin.arn}:*"]
  }

  statement {
    actions = ["ssm:GetParameter"]
    resources = [
      aws_ssm_parameter.origin_secret.arn,
      aws_ssm_parameter.session_key.arn,
    ]
  }

  statement {
    actions   = local.table_actions
    resources = [aws_dynamodb_table.main.arn]
  }

  # Closing revoked devices' WebSockets (I31).
  statement {
    actions   = ["execute-api:ManageConnections"]
    resources = [local.ws_connections_arn]
  }
}

resource "aws_iam_role_policy" "admin" {
  name   = "karachat-admin"
  role   = aws_iam_role.admin.id
  policy = data.aws_iam_policy_document.admin.json
}

data "archive_file" "admin" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/admin.mjs"
  output_path = "${path.module}/generated/admin.zip"
}

resource "aws_lambda_function" "admin" {
  function_name = "karachat-admin"
  role          = aws_iam_role.admin.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "admin.handler"
  memory_size   = 256
  timeout       = 10

  reserved_concurrent_executions = 1

  filename         = data.archive_file.admin.output_path
  source_code_hash = data.archive_file.admin.output_base64sha256

  environment {
    variables = merge(local.session_env, local.ws_mgmt_env)
  }

  depends_on = [aws_cloudwatch_log_group.admin, aws_iam_role_policy.admin]
}

# Auth NONE: the secret header from CloudFront is the lock; wrap() answers 403 without it.
resource "aws_lambda_function_url" "admin" {
  function_name      = aws_lambda_function.admin.function_name
  authorization_type = "NONE"

  # The provider adds FunctionURLAllowPublicAccess itself when it creates the URL and skips it if it exists.
  # Our permissions go first, or the two race (409).
  depends_on = [aws_lambda_permission.admin_url, aws_lambda_permission.admin_invoke]
}

resource "aws_lambda_permission" "admin_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  function_name          = aws_lambda_function.admin.function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*" # justified: a NONE-auth Function URL is public by design; wrap() checks x-origin-secret
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "admin_invoke" {
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  function_name            = aws_lambda_function.admin.function_name
  action                   = "lambda:InvokeFunction"
  principal                = "*" # justified: same as above, required for NONE-auth Function URLs since 2025
  invoked_via_function_url = true
}
