# Step 5 slice B: API Gateway WebSocket at wss://ws.<domain> for the "you have mail" ping, plus the VAPID key
# for empty Web Pushes. One Lambda (karachat-ws) for $connect (session checked there), $disconnect and $default.
# No access or execution logging on the stage (I7). Cost: about $0.05-0.30/month at 50 people (connection minutes and
# messages; no free tier after the first year).

locals {
  ws_domain = "ws.${var.domain_name}"
  ws_stage  = "prod"
  # Post and close on this API's connections only (I11). The account, admin and auth Lambdas need it to ping and to
  # close revoked devices' sockets; ws to close the previous connection of a device.
  ws_connections_arn = "${aws_apigatewayv2_api.ws.execution_arn}/${local.ws_stage}/*/@connections/*"
  ws_mgmt_env = {
    WS_MGMT_URL = "https://${aws_apigatewayv2_api.ws.id}.execute-api.eu-central-1.amazonaws.com/${local.ws_stage}"
  }
}

# The VAPID key sits in Terraform state, as the origin secret does. Never rotate it casually:
# every browser's subscription is bound to it, so rotating means everyone turns notifications on again.
resource "tls_private_key" "vapid" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

# Cloudflare TURN key id and API token, JSON {"id","token"}. Terraform creates a placeholder and never
# reads the value back into state; the user sets it with `aws ssm put-parameter --overwrite` (README, "AWS serverless", step 7).
resource "aws_ssm_parameter" "turn" {
  name  = "/karachat/turn"
  type  = "SecureString"
  value = "unset"
  lifecycle {
    ignore_changes = [value]
  }
}

resource "aws_ssm_parameter" "vapid" {
  name  = "/karachat/vapid-key"
  type  = "SecureString"
  value = tls_private_key.vapid.private_key_pem_pkcs8
}

# The default execute-api endpoint stays reachable: $connect checks the Origin and the session there too,
# and the account Lambdas post to @connections through it.
resource "aws_apigatewayv2_api" "ws" {
  name                       = "karachat-ws"
  protocol_type              = "WEBSOCKET"
  route_selection_expression = "$request.body.t"
}

resource "aws_apigatewayv2_integration" "ws" {
  api_id             = aws_apigatewayv2_api.ws.id
  integration_type   = "AWS_PROXY"
  integration_uri    = aws_lambda_function.ws.invoke_arn
  integration_method = "POST"
}

resource "aws_apigatewayv2_route" "ws" {
  for_each  = toset(["$connect", "$disconnect", "$default"])
  api_id    = aws_apigatewayv2_api.ws.id
  route_key = each.value
  target    = "integrations/${aws_apigatewayv2_integration.ws.id}"
}

resource "aws_apigatewayv2_stage" "ws" {
  api_id      = aws_apigatewayv2_api.ws.id
  name        = local.ws_stage
  auto_deploy = true

  # A low ceiling on connects and frames for everyone together; the session check is in $connect.
  default_route_settings {
    throttling_burst_limit = 5
    throttling_rate_limit  = 2
    logging_level          = "OFF"
    data_trace_enabled     = false
  }
}

resource "aws_lambda_permission" "ws" {
  statement_id  = "AllowApiGatewayWs"
  function_name = aws_lambda_function.ws.function_name
  action        = "lambda:InvokeFunction"
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.ws.execution_arn}/${local.ws_stage}/*"
}

resource "aws_cloudwatch_log_group" "ws" {
  name              = "/aws/lambda/karachat-ws"
  retention_in_days = 14
}

resource "aws_iam_role" "ws" {
  name               = "karachat-ws"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "ws" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.ws.arn}:*"]
  }

  statement {
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.session_key.arn]
  }

  statement {
    actions   = local.table_actions
    resources = [aws_dynamodb_table.main.arn]
  }

  statement {
    actions   = ["execute-api:ManageConnections"]
    resources = [local.ws_connections_arn]
  }
}

resource "aws_iam_role_policy" "ws" {
  name   = "karachat-ws"
  role   = aws_iam_role.ws.id
  policy = data.aws_iam_policy_document.ws.json
}

data "archive_file" "ws" {
  type        = "zip"
  source_file = "${path.module}/../backend/dist/ws.mjs"
  output_path = "${path.module}/generated/ws.zip"
}

resource "aws_lambda_function" "ws" {
  function_name = "karachat-ws"
  role          = aws_iam_role.ws.arn
  runtime       = "nodejs24.x"
  architectures = ["arm64"]
  handler       = "ws.handler"
  memory_size   = 256
  timeout       = 10

  reserved_concurrent_executions = 2

  filename         = data.archive_file.ws.output_path
  source_code_hash = data.archive_file.ws.output_base64sha256

  environment {
    variables = merge(local.ws_mgmt_env, {
      SESSION_KEY_PARAM = aws_ssm_parameter.session_key.name
      TABLE_NAME        = aws_dynamodb_table.main.name
      APP_ORIGIN        = "https://${var.domain_name}"
    })
  }

  depends_on = [aws_cloudwatch_log_group.ws, aws_iam_role_policy.ws]
}

# wss://ws.<domain>: a fixed name the CSP can list (frontend/csp.ts). Regional certificate in eu-central-1.
resource "aws_acm_certificate" "ws" {
  domain_name       = local.ws_domain
  validation_method = "DNS"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "ws_cert_validation" {
  for_each = {
    for o in aws_acm_certificate.ws.domain_validation_options : o.domain_name => o
  }

  zone_id         = data.aws_route53_zone.app.zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "ws" {
  certificate_arn         = aws_acm_certificate.ws.arn
  validation_record_fqdns = [for r in aws_route53_record.ws_cert_validation : r.fqdn]
}

resource "aws_apigatewayv2_domain_name" "ws" {
  domain_name = local.ws_domain

  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.ws.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

resource "aws_apigatewayv2_api_mapping" "ws" {
  api_id      = aws_apigatewayv2_api.ws.id
  domain_name = aws_apigatewayv2_domain_name.ws.id
  stage       = aws_apigatewayv2_stage.ws.id
}

resource "aws_route53_record" "ws" {
  zone_id = data.aws_route53_zone.app.zone_id
  name    = local.ws_domain
  type    = "A"

  alias {
    name                   = aws_apigatewayv2_domain_name.ws.domain_name_configuration[0].target_domain_name
    zone_id                = aws_apigatewayv2_domain_name.ws.domain_name_configuration[0].hosted_zone_id
    evaluate_target_health = false
  }
}
