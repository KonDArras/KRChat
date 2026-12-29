#!/usr/bin/env bash
# Creates the first (admin) invite and prints its link ONCE. The token is never written to a file;
# DynamoDB gets only its SHA-256, like every invite. 24-hour TTL. Run in WSL after the first deploy:
#   AWS_PROFILE=default scripts/bootstrap-admin.sh
# Whoever signs up with the link becomes the admin, so open it yourself, right away.
set -euo pipefail
export AWS_REGION=eu-central-1 AWS_PAGER=""

acct=$(aws sts get-caller-identity --query Account --output text)
[ "$acct" = "000000000000" ] || { echo "refusing: account $acct is not KaraChat's" >&2; exit 1; }

token=$(head -c 16 /dev/urandom | basenc --base64url | tr -d '=')            # 128 bits, 22 chars
id=$(printf %s "$token" | sha256sum | cut -d' ' -f1 | tr a-f A-F | basenc --base16 -d | basenc --base64url | tr -d '=')
exp=$(( $(date +%s) + 86400 ))

aws dynamodb put-item --table-name karachat \
  --condition-expression "attribute_not_exists(pk)" \
  --item "{\"pk\":{\"S\":\"INV#$id\"},\"sk\":{\"S\":\"-\"},\"by\":{\"NULL\":true},\"admin\":{\"BOOL\":true},\"expiresAt\":{\"N\":\"$exp\"}}"

echo "Admin invite (valid 24 hours, shown only now):"
echo "https://chat.example.org/#/invite/$token"
