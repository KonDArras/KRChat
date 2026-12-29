output "app_url" {
  value = "https://${var.domain_name}"
}

output "distribution_id" {
  value = aws_cloudfront_distribution.app.id
}

output "site_bucket" {
  value = aws_s3_bucket.site.bucket
}

# name -> raw Function URL, for deploy.sh and smoke.sh (each must answer 403 without the secret).
output "function_urls" {
  value = {
    hello   = aws_lambda_function_url.hello.function_url
    auth    = aws_lambda_function_url.auth.function_url
    account = aws_lambda_function_url.account.function_url
    admin   = aws_lambda_function_url.admin.function_url
  }
}

output "table_name" {
  value = aws_dynamodb_table.main.name
}
