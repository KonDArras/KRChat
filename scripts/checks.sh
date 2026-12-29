#!/usr/bin/env bash
# Local security gate (I10, I20). Fails closed: a missing tool or a failing check exits non-zero.
# Usage: scripts/checks.sh [--stage tools|sinks|lint|typecheck|test|e2e|infra|audit|selftest]   (run in WSL)
# CHECKS_ROOT overrides the repo root (used by test-checks.sh).
set -euo pipefail

SELF="${BASH_SOURCE[0]}"
ROOT="${CHECKS_ROOT:-$(cd "${SELF%/*}/.." && pwd)}"
cd "$ROOT"

STAGES=(tools sinks lint typecheck test e2e infra audit selftest)
REQUIRED=(node npm npx cargo cargo-audit osv-scanner gitleaks grep wasm-pack trivy terraform)

stage_tools() {
  local t missing=0
  for t in "${REQUIRED[@]}"; do
    if ! command -v "$t" >/dev/null 2>&1; then
      echo "missing tool: $t"
      missing=1
    fi
  done
  return "$missing"
}

# forbid <description> <ERE> <filter-ERE or ""> <paths...>
# Fails when the pattern matches in shipped source. Lines whose file matches the filter are ignored.
# Exclusions are exact paths applied to grep output (not --exclude-dir, which would match any dir of that name):
# generated output (frontend/src/kcore/wasm/, frontend/dist/, backend/dist/) and *.test.ts(x) files. Tests sit
# next to the code and are never bundled (vite/esbuild entry points do not import them), so suffix-only is safe.
GENERATED='^(frontend/src/kcore/wasm|frontend/dist|backend/dist|hosting/home/dist)/'
TESTFILE='^[^:]*\.test\.tsx?:'
forbid() {
  local desc=$1 pat=$2 filter=$3 out rc=0
  shift 3
  out=$(grep -rnHE --include='*.ts' --include='*.tsx' --include='*.mts' --include='*.cts' --include='*.js' --include='*.jsx' --include='*.mjs' --include='*.cjs' --include='*.html' -e "$pat" "$@" 2>&1) || rc=$?
  if [ "$rc" -gt 1 ]; then
    echo "sinks: grep error for '$desc':"
    echo "$out"
    return 1
  fi
  if [ "$rc" -eq 0 ]; then
    out=$(printf '%s\n' "$out" | grep -vE "$GENERATED" | grep -vE "$TESTFILE" || true)
    if [ -n "$filter" ]; then
      out=$(printf '%s\n' "$out" | grep -vE "$filter" || true)
    fi
  fi
  if [ "$rc" -eq 0 ] && [ -n "$out" ]; then
    echo "sinks: FORBIDDEN $desc"
    echo "$out"
    return 1
  fi
  return 0
}

stage_sinks() {
  local fail=0 d
  for d in frontend/src frontend/public backend shared; do
    [ -d "$d" ] || { echo "sinks: missing directory $d"; fail=1; }
  done
  [ -f frontend/index.html ] || { echo "sinks: missing frontend/index.html"; fail=1; }
  [ -f frontend/public/sw.js ] || { echo "sinks: missing frontend/public/sw.js"; fail=1; }
  [ -f package-lock.json ] || { echo "sinks: missing package-lock.json"; fail=1; }
  [ "$fail" -eq 0 ] || return 1

  # S1: only frontend/src/kcore/ may receive postMessage traffic (sw.js included). The exceptions: frontend/src/chat/ping.ts
  # (the content-free "poll now" wake-ups from the mail socket and the service worker) and frontend/src/call/rtc.ts
  # (a P2P file's data channel: sealed pieces, each checked against the hash list MLS signed).
  forbid "S1 message channel outside frontend/src/kcore/" \
    "addEventListener\(\s*(['\"]message|\$)|onmessage|MessageChannel|BroadcastChannel|SharedWorker" '^frontend/src/(kcore/|chat/ping\.ts:|call/rtc\.ts:[0-9]+:\s*(d\.onmessage = \(e\) => void early|export const onData = ))' \
    frontend/src frontend/public || fail=1
  # HTML and code-eval sinks.
  forbid "HTML/eval sink" \
    'dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function' "" \
    frontend/src frontend/public backend shared hosting frontend/index.html frontend/*.ts || fail=1
  # I2: raw crypto primitives only in the kcore worker. Matches .subtle, destructured subtle, getRandomValues;
  # a dependency-injected parameter named subtle (kcore/engine.ts) is not a source of crypto, so it is not matched.
  forbid "I2 subtle/getRandomValues outside frontend/src/kcore/worker.ts" \
    '\.subtle\b|\bsubtle\b[^=]*=\s*(crypto|self|globalThis|window)\b|\bgetRandomValues\b' '^frontend/src/kcore/worker\.ts:' frontend/src || fail=1
  # I4/I18: the service worker caches only through addAll at install.
  forbid "I4 cache .put( or .add( in sw.js" '\.(put|add)\(' "" frontend/public/sw.js || fail=1
  # I42: links open and blob: URLs are made in one helper (confirm with the host first; octet-stream downloads;
  # revoked on chat close). Signup.tsx saves the recovery words as a text file.
  forbid "I42 window.open/createObjectURL outside frontend/src/chat/files.ts" \
    'window\.open\(|createObjectURL' '^frontend/src/(chat/files\.ts|screens/Signup\.tsx):' frontend/src frontend/public || fail=1
  # I48: WebRTC and the camera/microphone live in one file.
  forbid "I48 RTCPeerConnection/getUserMedia/RTCDataChannel outside frontend/src/call/rtc.ts" \
    'RTCPeerConnection|getUserMedia|createDataChannel|getDisplayMedia' '^frontend/src/call/rtc\.ts:' frontend/src frontend/public || fail=1
  # I6: no console in the backend (use backend/lib/log.ts).
  forbid "I6 console. in backend" 'console\.' "" backend hosting || fail=1
  # T1: every resolved URL comes from the npm registry.
  local bad
  bad=$(grep -E '"resolved"' package-lock.json | grep -vE '"resolved": *"https://registry\.npmjs\.org/' || true)
  if [ -n "$bad" ]; then
    echo "sinks: FORBIDDEN T1 non-npmjs resolved URL in package-lock.json"
    echo "$bad"
    fail=1
  fi
  return "$fail"
}

stage_lint() { npm run --silent lint; }
stage_typecheck() { npm run --silent typecheck; }
stage_test() { npm test --silent; }
stage_e2e() { npm run --silent e2e; }

# Terraform format and validity, trivy, and the offline policy test. Needs no AWS credentials.
stage_infra() {
  local fail=0 d
  export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.terraform.d/plugin-cache}"
  mkdir -p "$TF_PLUGIN_CACHE_DIR"
  node scripts/gen-csp.mjs || return 1
  terraform fmt -check -recursive infra || fail=1
  for d in infra infra/shared; do
    # Own data dir: after a real deploy, infra/.terraform points at the S3 backend, and validate must stay offline.
    tfd=$(mktemp -d)
    (cd "$d" && TF_DATA_DIR="$tfd" terraform init -backend=false -input=false >/dev/null && TF_DATA_DIR="$tfd" terraform validate) || fail=1
    rm -rf "$tfd"
  done
  trivy config --skip-check-update --config infra/trivy.yaml infra || fail=1
  npx vitest run infra/tests || fail=1
  return "$fail"
}

stage_audit() {
  local fail=0 cfg
  npm audit --omit=dev --audit-level=low || fail=1
  npm audit --audit-level=high || fail=1
  (cd crates/kcore && cargo audit) || fail=1 # uses crates/kcore/.cargo/audit.toml
  osv-scanner scan source --config osv-scanner.toml -L package-lock.json -L crates/kcore/Cargo.lock || fail=1
  # gitleaks has no exclude flag: extend the default rules with a path allowlist. .gitleaksignore still applies.
  cfg=$(mktemp)
  cat >"$cfg" <<'EOF'
[extend]
useDefault = true

[[allowlists]]
description = "build output and dependencies"
paths = ['''(^|/)(node_modules|target|dist|\.terraform|\.git)/''']
EOF
  gitleaks dir --redact --no-banner --config "$cfg" . || fail=1
  rm -f "$cfg"
  return "$fail"
}

# E2 proof. Skipped when test-checks.sh itself calls us, to avoid recursion.
stage_selftest() {
  if [ "${CHECKS_NO_SELFTEST:-}" = 1 ]; then
    return 0
  fi
  bash "$ROOT/scripts/test-checks.sh"
}

run_stage() {
  local rc=0
  set +e
  (
    set -e
    "stage_$1"
  )
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    echo "== FAILED: $1"
    FAILED+=("$1")
  else
    echo "== ok: $1"
  fi
}

FAILED=()
if [ "${1:-}" = "--stage" ]; then
  want="${2:-}"
  case " ${STAGES[*]} " in
    *" $want "*) ;;
    *) echo "unknown stage '$want' (stages: ${STAGES[*]})" >&2; exit 2 ;;
  esac
  run_stage "$want"
else
  [ $# -eq 0 ] || { echo "usage: checks.sh [--stage <name>]" >&2; exit 2; }
  run_stage tools
  if [ ${#FAILED[@]} -eq 0 ]; then
    for s in "${STAGES[@]:1}"; do run_stage "$s"; done
  fi
fi

if [ ${#FAILED[@]} -ne 0 ]; then
  echo "checks FAILED: ${FAILED[*]}"
  exit 1
fi
echo "checks passed"
