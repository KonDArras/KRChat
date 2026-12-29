#!/usr/bin/env bash
# Starts the call relay and restarts it when the home's public address changes.
set -euo pipefail
: "${KC_DOMAIN:?}" "${KC_TURN_SECRET:?}"
CONF=${KC_TURN_DIR:-/tmp}/turnserver.conf
resolve() { getent ahostsv4 "$KC_DOMAIN" | awk 'NR == 1 { print $1 }'; }

start() { # <public address>
  (umask 077; cat >"$CONF" <<EOF
listening-port=3478
min-port=49160
max-port=49199
external-ip=$1
realm=$KC_DOMAIN
use-auth-secret
static-auth-secret=$KC_TURN_SECRET
fingerprint
no-cli
no-tls
no-dtls
no-multicast-peers
no-tcp-relay
user-quota=12
total-quota=40
max-bps=500000
log-file=/dev/null
no-stdout-log
pidfile=${KC_TURN_DIR:-/tmp}/turn.pid
EOF
  # Never a way into the home network or to this computer (SSRF).
  for r in 0.0.0.0-0.255.255.255 10.0.0.0-10.255.255.255 100.64.0.0-100.127.255.255 127.0.0.0-127.255.255.255 \
    169.254.0.0-169.254.255.255 172.16.0.0-172.31.255.255 192.0.0.0-192.0.0.255 192.168.0.0-192.168.255.255 \
    198.18.0.0-198.19.255.255 224.0.0.0-255.255.255.255 ::-::1 ::ffff:0:0-::ffff:ffff:ffff 64:ff9b::-64:ff9b:1:ffff:ffff:ffff:ffff:ffff \
    2002::-2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
    fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff; do echo "denied-peer-ip=$r" >>"$CONF"; done)
  turnserver -c "$CONF" >/dev/null 2>&1 &
  pid=$!
}

ip="" pid=""
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null; exit 0' TERM INT
while :; do
  now=$(resolve || true)
  if [ -n "$now" ] && [ "$now" != "$ip" ]; then
    [ -z "$pid" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
    ip=$now
    start "$ip"
  fi
  if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then exit 1; fi # Docker starts it again
  sleep "${KC_TURN_EVERY:-60}" &
  wait $! || true
done
