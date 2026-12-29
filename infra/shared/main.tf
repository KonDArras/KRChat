# Once-per-account cost guard rails, with their own state. Applied by hand, rarely,
# never by scripts/deploy.sh. In WSL, from the repo root, with account 000000000000 confirmed:
#   wsl.exe -d Debian -- bash -lc 'cd /path/to/karachat/infra/shared && export AWS_PROFILE=default AWS_REGION=eu-central-1 AWS_PAGER="" && terraform init && terraform plan -out=tfplan'
# Read the plan, then (with the user's go-ahead): terraform apply tfplan
# The tag filter only works after billing has seen a resource tagged customer=KaraChat (up to 24 h).

terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  backend "s3" {
    bucket       = "karachat-tfstate-000000000000"
    key          = "karachat/shared.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region              = "eu-central-1"
  allowed_account_ids = ["000000000000"]

  default_tags {
    tags = {
      customer = "KaraChat"
    }
  }
}

# Lets the bill (and the budgets below) be filtered by the tag.
resource "aws_ce_cost_allocation_tag" "customer" {
  tag_key = "customer"
  status  = "Active"
}

locals {
  tag_filter = "user:customer$KaraChat" # KaraChat's own spend only
}

# Target: actual spend passes $1.
resource "aws_budgets_budget" "target" {
  name         = "karachat-target"
  budget_type  = "COST"
  limit_amount = "1"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name   = "TagKeyValue"
    values = [local.tag_filter]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }
}

# Ceiling: forecast or actual passes $3.
resource "aws_budgets_budget" "ceiling" {
  name         = "karachat-ceiling"
  budget_type  = "COST"
  limit_amount = "3"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name   = "TagKeyValue"
    values = [local.tag_filter]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }
}
