#!/usr/bin/env bash
# Deploy. Run in WSL, from anywhere. Two steps, so the user reads the plan in between:
#   scripts/deploy.sh plan    account + region checks, checks.sh, builds, saves infra/.deploy/tfplan, shows it
#   scripts/deploy.sh apply   applies exactly that saved plan, syncs S3, invalidates, writes /build.txt, smoke tests
# infra/shared (budgets) is applied by hand, never here (see the top of infra/shared/main.tf).
set -euo pipefail
umask 077 # the saved plan holds the origin secret in plaintext: owner only, and deleted after use

ROOT="$(cd "${BASH_SOURCE[0]%/*}/.." && pwd)"
cd "$ROOT"
MODE="${1:-}"
[ $# -eq 1 ] && { [ "$MODE" = plan ] || [ "$MODE" = apply ]; } || { echo "usage: deploy.sh plan|apply" >&2; exit 2; }

ACCOUNT=000000000000
for v in AWS_REGION AWS_DEFAULT_REGION; do
  if [ -n "${!v:-}" ] && [ "${!v}" != eu-central-1 ]; then
    echo "deploy: refusing, $v=${!v} (must be eu-central-1 or unset)" >&2
    exit 1
  fi
done
export AWS_PROFILE=default AWS_REGION=eu-central-1 AWS_PAGER=""

got=$(aws sts get-caller-identity --query Account --output text) || { echo "deploy: sts get-caller-identity failed" >&2; exit 1; }
if [ "$got" != "$ACCOUNT" ]; then
  echo "deploy: refusing, AWS account is '$got', expected $ACCOUNT (profile $AWS_PROFILE)" >&2
  exit 1
fi

TF=(terraform -chdir=infra)
DEPLOY=infra/.deploy
rm_plan() { rm -f "$DEPLOY/tfplan" "$DEPLOY/hash"; }

# Sha256 of the sorted per-file sha256sum list of frontend/dist, build.txt excluded.
dist_hash() {
  (cd frontend/dist && find . -type f ! -path ./build.txt -print0 | xargs -0 sha256sum | LC_ALL=C sort | sha256sum | cut -d' ' -f1)
}

if [ "$MODE" = plan ]; then
  scripts/checks.sh
  npm run build
  npm run build:backend
  [ -d frontend/dist ] || { echo "deploy: frontend/dist missing after build" >&2; exit 1; }
  HASH=$(dist_hash)
  node scripts/gen-csp.mjs
  "${TF[@]}" init -input=false
  mkdir -p -m 700 "$DEPLOY"
  rm_plan
  # A failed plan or failed check leaves no plan behind; a good one is kept for apply.
  trap '[ $? -eq 0 ] || rm_plan' EXIT
  "${TF[@]}" plan -input=false -out=.deploy/tfplan -var "build_id=$HASH"
  "${TF[@]}" show -no-color .deploy/tfplan
  # Every taggable planned resource carries customer=KaraChat; the stateful ones are never deleted or replaced.
  "${TF[@]}" show -json .deploy/tfplan | node -e '
    const plan = JSON.parse(require("fs").readFileSync(0, "utf8"));
    let bad = 0;
    for (const r of plan.resource_changes ?? []) {
      const after = r.change.after;
      if (after && after.tags_all && after.tags_all.customer !== "KaraChat") { console.error("UNTAGGED: " + r.address); bad = 1; }
      if (["aws_dynamodb_table", "aws_s3_bucket"].includes(r.type) && r.change.actions.includes("delete")) { console.error("STATEFUL DELETE/REPLACE: " + r.address); bad = 1; }
    }
    process.exit(bad);'
  echo "$HASH" >"$DEPLOY/hash"
  echo "deploy: plan saved ($DEPLOY/tfplan, build $HASH). Read it, then: scripts/deploy.sh apply"
  exit 0
fi

# apply: the plan is single-use. Removed on success and on any failure after this point.
trap rm_plan EXIT
[ -f "$DEPLOY/tfplan" ] && [ -f "$DEPLOY/hash" ] || { echo "deploy: no saved plan, run 'scripts/deploy.sh plan' first" >&2; exit 1; }
[ -d frontend/dist ] || { echo "deploy: frontend/dist missing" >&2; exit 1; }
for f in download/karachat.apk .well-known/assetlinks.json; do
  [ -f "frontend/dist/$f" ] || { echo "deploy: frontend/dist/$f missing (scripts/build-apk.sh)" >&2; exit 1; }
done
HASH=$(dist_hash)
[ "$HASH" = "$(cat "$DEPLOY/hash")" ] || { echo "deploy: frontend/dist changed since the plan, run plan again" >&2; exit 1; }

"${TF[@]}" apply -input=false .deploy/tfplan

BUCKET=$("${TF[@]}" output -raw site_bucket)
DIST=$("${TF[@]}" output -raw distribution_id)
APP=$("${TF[@]}" output -raw app_url)
# Every raw Function URL (hello, auth, account, admin), space separated, for the 403 check.
FNS=$("${TF[@]}" output -json function_urls | node -e 'process.stdout.write(Object.values(JSON.parse(require("fs").readFileSync(0, "utf8"))).join(" "))')

printf '%s\n' "$HASH" >frontend/dist/build.txt
# Hashed assets first (immutable), then the rest (no-cache). No --delete: old hashed assets keep serving old installs.
# .wasm gets its content type explicitly (needed for streaming compilation).
aws s3 sync frontend/dist/assets "s3://$BUCKET/assets" --exclude "*" --include "*.wasm" --content-type application/wasm --cache-control "public, max-age=31536000, immutable"
aws s3 sync frontend/dist/assets "s3://$BUCKET/assets" --cache-control "public, max-age=31536000, immutable"
aws s3 sync frontend/dist/download "s3://$BUCKET/download" --content-type application/vnd.android.package-archive --cache-control "no-cache"
aws s3 sync frontend/dist "s3://$BUCKET" --exclude "assets/*" --exclude "download/*" --cache-control "no-cache"
aws cloudfront create-invalidation --distribution-id "$DIST" --paths /index.html /sw.js /build.txt >/dev/null
# shellcheck disable=SC2086 # one argument per URL
scripts/smoke.sh "$APP" $FNS
echo "deploy: done, build $HASH at $APP"
