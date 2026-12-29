# Link previews (I8): a Lambda with no Function URL, outside any VPC, whose role can write its logs and
# nothing else. Only the account Lambda invokes it, after the session check and the limits. Reserved concurrency 1: one
# fetch at a time (cost, and an open-proxy bound). Free tier at 50 people.

resource "aws_cloudwatch_log_group" "unfurl" {
  name              = "/aws/lambda/karachat-unfurl"
  retention_in_days = 14
}

resource "aws_iam_role" "unfurl" {
  name               = "karachat-unfurl"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "unfurl" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.unfurl.arn}:*"]
  }
}

resource "aws_iam_role_policy" "unfurl" {
  name   = "karachat-unfurl"
  role   = aws_iam_role.unfurl.id
  policy = data.aws_iam_policy_document.unfurl.json
}

data "archive_file" "unfurl" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/unfurl.mjs"
  output_path = "${path.module}/generated/unfurl.zip"
}

resource "aws_lambda_function" "unfurl" {
  function_name = "karachat-unfurl"
  role          = aws_iam_role.unfurl.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "unfurl.handler"
  memory_size   = 256
  timeout       = 10 # the fetcher stops itself after 8 s; the account Lambda waits up to 15 s

  reserved_concurrent_executions = 1

  filename         = data.archive_file.unfurl.output_path
  source_code_hash = data.archive_file.unfurl.output_base64sha256

  depends_on = [aws_cloudwatch_log_group.unfurl, aws_iam_role_policy.unfurl]
}
