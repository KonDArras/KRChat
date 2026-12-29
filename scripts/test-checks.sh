#!/usr/bin/env bash
# E2 / I20 proof: scripts/checks.sh fails closed, and the sink greps and ESLint rules catch planted violations.
# Never touches the working tree: everything happens in a temp dir that is removed on exit. Run in WSL.
set -euo pipefail

REPO="$(cd "${BASH_SOURCE[0]%/*}/.." && pwd)"
CHECKS="$REPO/scripts/checks.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export CHECKS_NO_SELFTEST=1

FAILS=0
ok() { echo "ok:   $1"; }
bad() { echo "FAIL: $1"; FAILS=$((FAILS + 1)); }

# (a) every required tool, when missing, makes the tools stage fail and be named.
BASH_BIN="$(command -v bash)"
REQUIRED=(node npm npx cargo cargo-audit osv-scanner gitleaks grep wasm-pack trivy terraform)
ESSENTIALS=(bash env cat rm mkdir mktemp dirname)
for missing in "${REQUIRED[@]}"; do
  bin="$TMP/bin-$missing"
  mkdir "$bin"
  for t in "${REQUIRED[@]}" "${ESSENTIALS[@]}"; do
    [ "$t" = "$missing" ] && continue
    src="$(command -v "$t")" || { echo "test-checks: tool '$t' needed for the test is not installed"; exit 1; }
    ln -s "$src" "$bin/$t"
  done
  rc=0
  out=$(PATH="$bin" "$BASH_BIN" "$CHECKS" --stage tools 2>&1) || rc=$?
  if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -qx "missing tool: $missing"; then
    ok "tools: missing $missing is reported"
  else
    bad "tools: missing $missing (exit $rc): $out"
  fi
done

# (b) sink greps on a temp root: clean passes, each plant fails.
R="$TMP/root"
mkdir -p "$R/frontend/src/kcore" "$R/frontend/public" "$R/backend" "$R/shared" "$R/hosting"
for d in frontend/src frontend/public backend shared hosting; do
  [ -d "$REPO/$d" ] && tar -C "$REPO" --exclude=node_modules --exclude=wasm --exclude=dist -cf - "$d" | tar -C "$R" -xf -
done
mkdir -p "$R/frontend"
[ -f "$REPO/frontend/index.html" ] && cp "$REPO/frontend/index.html" "$R/frontend/" || echo "<!doctype html>" >"$R/frontend/index.html"
cp "$REPO"/frontend/*.ts "$R/frontend/" 2>/dev/null || true
[ -f "$R/frontend/csp.ts" ] || echo "export const x = 1;" >"$R/frontend/csp.ts"
[ -f "$R/frontend/public/sw.js" ] || echo "self.addEventListener('install', () => {});" >"$R/frontend/public/sw.js"
[ -f "$R/backend/handler.ts" ] || [ -n "$(ls "$R/backend" 2>/dev/null)" ] || echo "export const x = 1;" >"$R/backend/x.ts"
[ -f "$R/frontend/src/x.ts" ] || echo "export const x = 1;" >"$R/frontend/src/x.ts"
if [ -f "$REPO/package-lock.json" ]; then
  cp "$REPO/package-lock.json" "$R/package-lock.json"
else
  echo '{ "packages": {} }' >"$R/package-lock.json"
fi

sinks() { CHECKS_ROOT="$R" bash "$CHECKS" --stage sinks >"$TMP/sinks.out" 2>&1; }

if sinks; then ok "sinks: clean copy passes"; else bad "sinks: clean copy fails"; cat "$TMP/sinks.out"; fi

# plant <label> <file relative to root> <line>: append (or create) the line, expect failure, restore.
plant() {
  local label=$1 file="$R/$2" line=$3 existed=0
  if [ -e "$file" ]; then existed=1; cp "$file" "$TMP/backup"; fi
  mkdir -p "${file%/*}"
  printf '%s\n' "$line" >>"$file"
  if sinks; then bad "sinks: plant not caught: $label"; else ok "sinks: plant caught: $label"; fi
  if [ "$existed" -eq 1 ]; then cp "$TMP/backup" "$file"; else rm -f "$file"; fi
}

plant "window message listener outside kcore" frontend/src/plant.ts "window.addEventListener('message', () => {});"
plant "onmessage in sw.js" frontend/public/sw.js "self.onmessage = () => {};"
plant "MessageChannel outside kcore" frontend/src/plant.ts "const c = new MessageChannel();"
plant "BroadcastChannel outside kcore" frontend/src/plant.ts "const c = new BroadcastChannel('x');"
plant "SharedWorker outside kcore" frontend/src/plant.ts "const w = new SharedWorker('x.js');"
plant "addEventListener( then newline" frontend/src/plant.ts "self.addEventListener("
plant "subtle outside worker.ts" frontend/src/a.ts "export const d = crypto.subtle;"
plant "destructured subtle outside worker.ts" frontend/src/a.ts "const { subtle } = crypto;"
plant "getRandomValues outside worker.ts" frontend/src/a.ts "crypto.getRandomValues(new Uint8Array(1));"
plant "innerHTML in a dir named wasm (exclusion bypass)" frontend/src/a/wasm/x.ts "document.body.innerHTML = x;"
plant "innerHTML in a dir named dist (exclusion bypass)" frontend/src/a/dist/x.ts "document.body.innerHTML = x;"
plant "innerHTML in frontend/index.html" frontend/index.html "<script>document.body.innerHTML = x;</script>"
plant "eval in frontend/csp.ts" frontend/csp.ts "eval(x);"
plant "innerHTML" frontend/src/plant.ts "document.body.innerHTML = x;"
plant "eval in backend" backend/plant.ts "eval(x);"
plant "message listener in call/rtc.ts (only its data channel lines are allowed)" frontend/src/call/rtc.ts "self.addEventListener('message', () => {});"
plant "RTCPeerConnection outside call/rtc.ts" frontend/src/plant.ts "const pc = new RTCPeerConnection();"
plant "getUserMedia outside call/rtc.ts" frontend/src/screens/plant.tsx "navigator.mediaDevices.getUserMedia({ audio: true });"
plant "console.log in backend" backend/plant.ts "console.log(x);"
plant "console.log in hosting" hosting/home/plant.ts "console.log(x);"
plant "eval in hosting" hosting/home/plant.ts "eval(x);"
plant "window.open outside files.ts" frontend/src/plant.ts "window.open(u, '_blank');"
plant "createObjectURL outside files.ts" frontend/src/plant.ts "const u = URL.createObjectURL(b);"
plant "cache.put in sw.js" frontend/public/sw.js "caches.open('a').then((c) => c.put(r, s));"
plant "lockfile with non-npmjs resolved" package-lock.json '"resolved": "https://evil.example/x.tgz",'

if sinks; then ok "sinks: still clean after plants removed"; else bad "sinks: not clean after plants"; fi

# generated output stays excluded, and subtle is allowed in kcore/worker.ts
if (
  cd "$R"
  mkdir -p frontend/src/kcore/wasm
  echo "x.innerHTML = 1;" >frontend/src/kcore/wasm/g.js
  echo "crypto.subtle.digest();" >frontend/src/kcore/worker.ts
  sinks
); then ok "sinks: generated wasm/ and kcore/worker.ts subtle allowed"; else bad "sinks: generated/worker.ts wrongly rejected"; cat "$TMP/sinks.out"; fi
rm -rf "$R/frontend/src/kcore/wasm" "$R/frontend/src/kcore/worker.ts"

# a message listener inside frontend/src/kcore/ is allowed
if (
  cd "$R"
  echo "self.onmessage = () => {};" >frontend/src/kcore/worker.ts
  sinks
); then ok "sinks: onmessage allowed in kcore/"; else bad "sinks: onmessage wrongly rejected in kcore/"; fi
rm -f "$R/frontend/src/kcore/worker.ts"

# (c) ESLint rules: stdin plants must exit 1 (lint errors), a clean file must exit 0.
cd "$REPO"
lint() { # <filename> <code>
  printf '%s\n' "$2" | npx --no-install eslint --stdin --stdin-filename "$1" >"$TMP/lint.out" 2>&1
}
rc=0
lint frontend/src/clean.ts "export const x = 1;" || rc=$?
if [ "$rc" -eq 0 ]; then ok "eslint: clean file passes"; else bad "eslint: clean file fails (exit $rc)"; cat "$TMP/lint.out"; fi

lint_plant() { # <label> <filename> <code>
  rc=0
  lint "$2" "$3" || rc=$?
  if [ "$rc" -eq 1 ]; then ok "eslint: plant caught: $1"; else bad "eslint: plant not caught: $1 (exit $rc)"; fi
}
lint_plant "innerHTML" frontend/src/plant.ts "document.body.innerHTML = x;"
lint_plant "new Function" frontend/src/plant.ts "export const f = new Function('return 1');"
lint_plant "crypto.subtle outside worker.ts" frontend/src/plant.ts "export const d = crypto.subtle.digest('SHA-256', new Uint8Array(1));"
lint_plant "console.log in backend" backend/handlers/plant.ts "console.log('x');"

# (d) infra stage: a clean temp copy passes, each planted violation fails (no AWS credentials involved).
I="$TMP/infra-root"
mkdir -p "$I/scripts" "$I/frontend"
tar -C "$REPO" --exclude=.terraform --exclude=generated --exclude=.deploy -cf - infra | tar -C "$I" -xf -
cp "$REPO/scripts/gen-csp.mjs" "$I/scripts/"
cp "$REPO/frontend/csp.ts" "$I/frontend/"
cp "$REPO/vitest.config.ts" "$REPO/package.json" "$I/"
ln -s "$REPO/node_modules" "$I/node_modules"
infra() { CHECKS_ROOT="$I" bash "$CHECKS" --stage infra >"$TMP/infra.out" 2>&1; }

if infra; then ok "infra: clean copy passes"; else bad "infra: clean copy fails"; cat "$TMP/infra.out"; fi

# infra_plant <label> <file relative to infra/> <JS expression turning the source text s into the planted text>
infra_plant() {
  local label=$1 file="$I/infra/$2"
  cp "$file" "$TMP/backup"
  node -e "const fs=require('fs');const f=process.argv[1];const s=fs.readFileSync(f,'utf8');const n=($3);if(n===s)process.exit(3);fs.writeFileSync(f,n)" "$file" || { bad "infra: plant did not apply: $label"; cp "$TMP/backup" "$file"; return; }
  if infra; then bad "infra: plant not caught: $label"; else ok "infra: plant caught: $label"; fi
  cp "$TMP/backup" "$file"
}
infra_plant "unformatted .tf" variables.tf "s.replace('variable \"domain_name\" {','variable   \"domain_name\"   {')"
infra_plant "public bucket" frontend.tf "s.replace('block_public_acls       = true','block_public_acls       = false')"
infra_plant "missing customer tag" main.tf "s.replace(/customer = \"KaraChat\"/g,'owner = \"KaraChat\"')"
infra_plant "Lambda without reserved concurrency" api.tf "s.replace(/ *reserved_concurrent_executions = [0-9]+\n/,'')"
if infra; then ok "infra: still clean after plants removed"; else bad "infra: not clean after plants"; cat "$TMP/infra.out"; fi

# (e) deploy.sh refuses before changing anything, and leaves no saved plan behind. Stub aws/terraform/npm only write marker files.
D="$TMP/deploy-root"
STUBS="$TMP/stubs"
MARK="$TMP/marks"
mkdir -p "$D/scripts" "$STUBS" "$D/infra" "$D/frontend/dist"
cp "$REPO/scripts/deploy.sh" "$D/scripts/"
echo "export {};" >"$D/scripts/gen-csp.mjs"
cat >"$D/scripts/checks.sh" <<'STUB'
#!/usr/bin/env bash
touch "$MARK/checks"
exit "${STUB_CHECKS_RC:-0}"
STUB
cat >"$D/scripts/smoke.sh" <<'STUB'
#!/usr/bin/env bash
touch "$MARK/smoke"
STUB
cat >"$STUBS/aws" <<'STUB'
#!/usr/bin/env bash
touch "$MARK/aws-any"
if [ "$1 $2" = "sts get-caller-identity" ]; then echo "${STUB_ACCOUNT:-000000000000}"; exit 0; fi
touch "$MARK/aws-$1-$2"
STUB
cat >"$STUBS/terraform" <<'STUB'
#!/usr/bin/env bash
touch "$MARK/terraform"
case " $* " in
  *" show "*-json*) cat "$STUB_PLAN_JSON" ;;
  *" output "*-json*) echo '{"hello":"https://stub"}' ;;
  *" output "*) echo stub ;;
  *" apply "*) touch "$MARK/terraform-apply"; [ -z "${STUB_TF_FAIL:-}" ] || exit 1 ;;
esac
STUB
printf '#!/usr/bin/env bash\ntouch "$MARK/npm"\n' >"$STUBS/npm"
chmod +x "$D/scripts/"*.sh "$STUBS/"*

dist_hash() { (cd "$D/frontend/dist" && find . -type f ! -path ./build.txt -print0 | xargs -0 sha256sum | LC_ALL=C sort | sha256sum | cut -d' ' -f1); }
saved_plan() { mkdir -p "$D/infra/.deploy"; echo secret >"$D/infra/.deploy/tfplan"; echo "${1:-0000}" >"$D/infra/.deploy/hash"; }
plan_left() { [ -e "$D/infra/.deploy/tfplan" ] || [ -e "$D/infra/.deploy/hash" ]; }

# deploy_case <label> <mode> <markers that must be absent, comma separated> [VAR=value...]
deploy_case() {
  local label=$1 mode=$2 absent=$3 m rc=0
  shift 3
  rm -rf "$MARK"
  mkdir -p "$MARK"
  env MARK="$MARK" PATH="$STUBS:$PATH" "$@" bash "$D/scripts/deploy.sh" "$mode" >"$TMP/deploy.out" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then bad "deploy: $label: exit 0"; return; fi
  for m in ${absent//,/ }; do
    if [ -e "$MARK/$m" ]; then bad "deploy: $label: ran $m"; return; fi
  done
  ok "deploy: $label refused"
}
NOAWS="aws-any,checks,npm,terraform,smoke"
echo x >"$D/frontend/dist/index.html"
mkdir -p "$D/frontend/dist/download" "$D/frontend/dist/.well-known"
echo PK >"$D/frontend/dist/download/karachat.apk"
echo '[]' >"$D/frontend/dist/.well-known/assetlinks.json"
deploy_case "AWS_REGION=eu-west-1" plan "$NOAWS" AWS_REGION=eu-west-1
deploy_case "AWS_DEFAULT_REGION=us-east-1" apply "$NOAWS" AWS_DEFAULT_REGION=us-east-1
deploy_case "wrong account (plan)" plan "checks,npm,terraform,smoke" STUB_ACCOUNT=123456789012
deploy_case "wrong account (apply)" apply "checks,npm,terraform,smoke,aws-s3-sync" STUB_ACCOUNT=123456789012
deploy_case "failing checks" plan "npm,terraform,smoke" STUB_CHECKS_RC=1
deploy_case "apply with no saved plan" apply "terraform,aws-s3-sync,aws-cloudfront-create-invalidation,smoke"
deploy_case "unknown mode" bogus "$NOAWS"
rm -rf "$D/infra/.deploy"
mkdir -p "$D/infra/.deploy"
echo secret >"$D/infra/.deploy/tfplan"
deploy_case "apply with a plan but no hash" apply "terraform,aws-s3-sync,smoke"
saved_plan 0000
deploy_case "apply when frontend/dist changed" apply "terraform,aws-s3-sync,smoke"
if plan_left; then bad "deploy: a refused apply left the saved plan behind"; else ok "deploy: a refused apply removes the saved plan"; fi
mv "$D/frontend/dist/download/karachat.apk" "$TMP/apk"
saved_plan "$(dist_hash)"
deploy_case "apply without the APK" apply "terraform,aws-s3-sync,smoke"
mv "$TMP/apk" "$D/frontend/dist/download/karachat.apk"

# plan with a stubbed `terraform show -json`: a good plan is kept, a bad one is refused and leaves nothing.
GOOD='{"resource_changes":[{"address":"a","type":"aws_lambda_function","change":{"actions":["update"],"after":{"tags_all":{"customer":"KaraChat"}}}}]}'
DEL='{"resource_changes":[{"address":"t","type":"aws_dynamodb_table","change":{"actions":["delete","create"],"after":{"tags_all":{"customer":"KaraChat"}}}}]}'
DELB='{"resource_changes":[{"address":"b","type":"aws_s3_bucket","change":{"actions":["delete"],"after":null}}]}'
UNTAG='{"resource_changes":[{"address":"u","type":"aws_lambda_function","change":{"actions":["create"],"after":{"tags_all":{"customer":"Other"}}}}]}'
NOTAG='{"resource_changes":[{"address":"n","type":"aws_lambda_function","change":{"actions":["create"],"after":{"tags_all":{}}}}]}'
plan_json() { # <label> <json> <ok|refused>
  local rc=0
  rm -rf "$MARK" "$D/infra/.deploy"
  mkdir -p "$MARK"
  printf '%s' "$2" >"$TMP/plan.json"
  env MARK="$MARK" STUB_PLAN_JSON="$TMP/plan.json" PATH="$STUBS:$PATH" bash "$D/scripts/deploy.sh" plan >"$TMP/deploy.out" 2>&1 || rc=$?
  if [ "$3" = ok ]; then
    if [ "$rc" -eq 0 ] && [ -f "$D/infra/.deploy/hash" ] && [ "$(stat -c %a "$D/infra/.deploy")" = 700 ]; then ok "deploy: plan: $1"; else bad "deploy: plan: $1 (exit $rc)"; cat "$TMP/deploy.out"; fi
  elif [ "$rc" -ne 0 ] && [ ! -e "$D/infra/.deploy/hash" ]; then ok "deploy: plan refused: $1"
  else bad "deploy: plan not refused: $1 (exit $rc)"; fi
}
plan_json "clean plan is saved (dir mode 700)" "$GOOD" ok
plan_json "deletes aws_dynamodb_table" "$DEL" refused
plan_json "deletes aws_s3_bucket" "$DELB" refused
plan_json "tags_all customer is not KaraChat" "$UNTAG" refused
plan_json "tags_all has no customer" "$NOTAG" refused

# apply: success and failure both remove the single-use plan (it holds the origin secret in plaintext).
rm -rf "$MARK" "$D/infra/.deploy"
mkdir -p "$MARK"
saved_plan "$(dist_hash)"
rc=0
env MARK="$MARK" PATH="$STUBS:$PATH" bash "$D/scripts/deploy.sh" apply >"$TMP/deploy.out" 2>&1 || rc=$?
if [ "$rc" -eq 0 ] && [ -e "$MARK/terraform-apply" ] && [ -e "$MARK/smoke" ] && ! plan_left; then ok "deploy: stubbed apply succeeds and no tfplan remains"; else bad "deploy: stubbed apply (exit $rc, plan left: $(plan_left && echo yes || echo no))"; cat "$TMP/deploy.out"; fi
rm -rf "$MARK"
mkdir -p "$MARK"
saved_plan "$(dist_hash)"
rc=0
env MARK="$MARK" STUB_TF_FAIL=1 PATH="$STUBS:$PATH" bash "$D/scripts/deploy.sh" apply >"$TMP/deploy.out" 2>&1 || rc=$?
if [ "$rc" -ne 0 ] && ! plan_left && [ ! -e "$MARK/aws-s3-sync" ]; then ok "deploy: failed apply removes tfplan and syncs nothing"; else bad "deploy: failed apply (exit $rc)"; fi

if [ "$FAILS" -ne 0 ]; then
  echo "test-checks: $FAILS failure(s)"
  exit 1
fi
echo "test-checks: all passed"
