#!/usr/bin/env bash
# Post-deploy smoke test: headers, caching and the origin lock. curl only.
# Usage: scripts/smoke.sh <app_url> <function_url>... (every raw Function URL). Needs infra/generated/csp.txt and frontend/dist/build.txt.
set -uo pipefail
ROOT="$(cd "${BASH_SOURCE[0]%/*}/.." && pwd)"
APP="${1:?usage: smoke.sh <app_url> <function_url>...}"
shift
[ $# -ge 1 ] || { echo "usage: smoke.sh <app_url> <function_url>..." >&2; exit 2; }
APP="${APP%/}"
CSP=$(cat "$ROOT/infra/generated/csp.txt")
HASH=$(tr -d '\n' <"$ROOT/frontend/dist/build.txt")
FAILS=0
check() { # <label> <expected> <actual>
  if [ "$2" = "$3" ]; then echo "ok:   $1"; else echo "FAIL: $1 (expected '$2', got '$3')"; FAILS=$((FAILS + 1)); fi
}
status() { curl -sS -o /dev/null -w '%{http_code}' "$@"; }
header() { # <header name> <url> [curl args]: value of the header, trimmed
  local n=$1 u=$2
  shift 2
  curl -sS -D - -o /dev/null "$@" "$u" | tr -d '\r' | grep -i "^$n:" | head -1 | sed -E 's/^[^:]*:[ ]*//'
}

for p in / /sw.js; do
  check "GET $p 200" 200 "$(status "$APP$p")"
  check "CSP on $p" "$CSP" "$(header content-security-policy "$APP$p")"
  check "HSTS on $p" "max-age=63072000; includeSubDomains" "$(header strict-transport-security "$APP$p")"
  check "nosniff on $p" nosniff "$(header x-content-type-options "$APP$p")"
  check "x-frame-options on $p" DENY "$(header x-frame-options "$APP$p")"
  check "referrer-policy on $p" no-referrer "$(header referrer-policy "$APP$p")"
  check "permissions-policy on $p" "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()" "$(header permissions-policy "$APP$p")"
  check "COOP on $p" same-origin "$(header cross-origin-opener-policy "$APP$p")"
  check "CORP on $p" same-origin "$(header cross-origin-resource-policy "$APP$p")"
done

check "http:// redirects 301" "301 ${APP}/" "$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "http://${APP#https://}/")"
check "/sw.js cache-control" no-cache "$(header cache-control "$APP/sw.js")"
check "/build.txt cache-control" no-cache "$(header cache-control "$APP/build.txt")"
check "/build.txt equals the local hash" "$HASH" "$(curl -sS "$APP/build.txt" | tr -d '\n')"

ASSET=$(cd "$ROOT/frontend/dist" && ls assets/*.js 2>/dev/null | head -1)
if [ -n "$ASSET" ]; then
  check "/$ASSET immutable" "public, max-age=31536000, immutable" "$(header cache-control "$APP/$ASSET")"
else
  echo "FAIL: no assets/*.js in frontend/dist"; FAILS=$((FAILS + 1))
fi

WASM=$(cd "$ROOT/frontend/dist" && ls assets/*.wasm 2>/dev/null | head -1)
if [ -n "$WASM" ]; then
  check "/$WASM content-type" application/wasm "$(header content-type "$APP/$WASM")"
else
  echo "FAIL: no assets/*.wasm in frontend/dist"; FAILS=$((FAILS + 1))
fi

# The Android app and the file that lets it open full screen.
check "/.well-known/assetlinks.json equals the local file" "$(tr -d ' \n' <"$ROOT/frontend/dist/.well-known/assetlinks.json")" \
  "$(curl -sS "$APP/.well-known/assetlinks.json" | tr -d ' \n')"
check "/.well-known/assetlinks.json content-type" application/json "$(header content-type "$APP/.well-known/assetlinks.json")"
check "/download/karachat.apk content-type" application/vnd.android.package-archive "$(header content-type "$APP/download/karachat.apk" -I)"

check "/api/hello 200" 200 "$(status "$APP/api/hello")"
check "/api/hello body" "{\"ok\":true,\"build\":\"$HASH\"}" "$(curl -sS "$APP/api/hello" | tr -d ' \n')"
check "/api/hello cache-control" no-store "$(header cache-control "$APP/api/hello")"

# I11: every raw Function URL refuses a request without the origin secret, whatever the path.
for FN in "$@"; do
  FN="${FN%/}"
  check "raw $FN GET is 403" 403 "$(status "$FN/api/")"
  check "raw $FN POST is 403" 403 "$(status -X POST -H 'Content-Type: application/json' -d '{}' "$FN/api/")"
done

[ "$FAILS" -eq 0 ] || { echo "smoke: $FAILS failure(s)"; exit 1; }
echo "smoke: all passed"
