# One root module, prod only. infra/shared/ holds the budgets (applied separately, by hand).
# Run in WSL; apply only through scripts/deploy.sh.

terraform {
  required_version = ">= 1.10" # native S3 state locking (use_lockfile)

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }

  # Created by hand once: see the README, "AWS serverless", step 2.
  backend "s3" {
    bucket       = "karachat-tfstate-000000000000"
    key          = "karachat/prod.tfstate"
    region       = "eu-central-1"
    encrypt      = true
    use_lockfile = true
  }
}

# A wrong profile can never touch another account.
provider "aws" {
  region              = "eu-central-1"
  allowed_account_ids = ["000000000000"]

  default_tags {
    tags = {
      customer = "KaraChat"
    }
  }
}

# CloudFront only takes ACM certificates from us-east-1.
provider "aws" {
  alias               = "us_east_1"
  region              = "us-east-1"
  allowed_account_ids = ["000000000000"]

  default_tags {
    tags = {
      customer = "KaraChat"
    }
  }
}
