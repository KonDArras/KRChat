#!/usr/bin/env bash
# One-off, idempotent: writes the reverse block row ACC#<blocked>/BY#<blocker> for every existing
# ACC#<blocker>/BLK#<blocked> row, so the directory can hide blockers. Run it BEFORE and AFTER `scripts/deploy.sh apply`
# (an unblock in between leaves a stale BY#, which only hides someone: it fails closed). Prints only the count, never ids.
#   AWS_PROFILE=default bash scripts/backfill-by.sh
set -euo pipefail
export AWS_REGION=eu-central-1 AWS_PAGER=""

acct=$(aws sts get-caller-identity --query Account --output text)
[ "$acct" = "000000000000" ] || { echo "refusing: account $acct is not KaraChat's" >&2; exit 1; }
[ "$AWS_REGION" = "eu-central-1" ] || { echo "refusing: region $AWS_REGION" >&2; exit 1; }

# The scan runs first, outside a process substitution, so a failed scan stops the script (set -e).
rows=$(aws dynamodb scan --table-name karachat \
  --filter-expression "begins_with(sk,:b)" --expression-attribute-values '{":b":{"S":"BLK#"}}' \
  --projection-expression "pk,sk" --page-size 100 \
  --query 'Items[].[pk.S,sk.S]' --output text)

n=0
while read -r pk sk; do
  [ -n "$pk" ] && [ "$pk" != "None" ] || continue
  aws dynamodb put-item --table-name karachat \
    --item "{\"pk\":{\"S\":\"ACC#${sk#BLK#}\"},\"sk\":{\"S\":\"BY#${pk#ACC#}\"}}"
  n=$((n + 1))
done <<<"$rows"
echo "BY# rows written: $n"
