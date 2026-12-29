#!/usr/bin/env bash
# Builds the general Android app, which asks for a server's domain and works with any KaraChat server.
# Run in WSL, from anywhere: scripts/build-general-apk.sh
#   out: hosting/home/public/download/karachat.apk and hosting/home/public/.well-known/assetlinks.json (commit both)
# Uses the tools of scripts/build-apk.sh in $KC_ANDROID_DIR/ (jdk, sdk, and the Gradle wrapper it leaves in twa/).
# The key is its own, in $KC_ANDROID_DIR/keys-general/. BACK THAT FOLDER UP: without it nobody can update the app,
# and every server would need a new assetlinks.json. Never put it in the repo or a chat.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
T=${KC_ANDROID_DIR:?set it to the folder scripts/build-apk.sh uses}
KEYS="$T/keys-general"
WORK="$T/general"
OUT="$REPO/hosting/home/public"
export JAVA_HOME="$T/jdk" ANDROID_HOME="$T/sdk" PATH="$T/jdk/bin:$PATH"
[ -x "$JAVA_HOME/bin/keytool" ] && [ -d "$ANDROID_HOME" ] || { echo "ERROR: install the tools first (see the top of scripts/build-apk.sh)." >&2; exit 1; }
[ -x "$T/twa/gradlew" ] || { echo "ERROR: no Gradle wrapper in $T/twa: run scripts/build-apk.sh once, then restore its two output files with git." >&2; exit 1; }

if [ ! -f "$KEYS/karachat.keystore" ]; then
  mkdir -p "$KEYS" && chmod 700 "$KEYS"
  (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=\n' >"$KEYS/password")
  keytool -genkeypair -keystore "$KEYS/karachat.keystore" -alias karachat -keyalg RSA -keysize 3072 -validity 10000 \
    -storepass:file "$KEYS/password" -dname "CN=KaraChat"
  chmod 600 "$KEYS/karachat.keystore"
  echo ">>> New signing key in $KEYS. Back that folder up now."
fi
KC_KEYSTORE="$KEYS/karachat.keystore" KC_KEYSTORE_PASSWORD=$(cat "$KEYS/password")
export KC_KEYSTORE KC_KEYSTORE_PASSWORD

# A fresh copy, so build output never lands in the repo.
rm -rf "$WORK" && mkdir -p "$WORK"
cp -R "$REPO/android/general/." "$WORK/"
cp -R "$T/twa/gradlew" "$T/twa/gradle" "$WORK/"
RES="$WORK/app/src/main/res"
mkdir -p "$RES/drawable-nodpi" "$RES/mipmap-xxxhdpi"
cp "$REPO/frontend/public/icon-maskable-512.png" "$RES/drawable-nodpi/icon_maskable.png"
cp "$REPO/frontend/public/icon-192.png" "$RES/mipmap-xxxhdpi/ic_launcher.png"

(cd "$WORK" && ./gradlew --no-daemon testReleaseUnitTest assembleRelease)
APK="$WORK/app/build/outputs/apk/release/app-release.apk"
SIGNER=$(find "$ANDROID_HOME/build-tools" -name apksigner -type f | sort -V | tail -1)
"$SIGNER" verify "$APK"

# From the same key that signed the APK, so the two can't drift.
FP=$(keytool -list -v -keystore "$KC_KEYSTORE" -alias karachat -storepass:env KC_KEYSTORE_PASSWORD | sed -n 's/^[[:space:]]*SHA256: //p')
[ -n "$FP" ] || { echo "ERROR: couldn't read the key's fingerprint" >&2; exit 1; }
CERTS=$("$SIGNER" verify --print-certs "$APK")
grep -qi "$(printf %s "$FP" | tr -d :)" <<<"$CERTS" || { echo "ERROR: the APK is signed with another key" >&2; exit 1; }
mkdir -p "$OUT/download" "$OUT/.well-known"
cp "$APK" "$OUT/download/karachat.apk"
cat >"$OUT/.well-known/assetlinks.json" <<EOF
[
  {
    "relation": ["delegate_permission/common.handle_all_urls"],
    "target": { "namespace": "android_app", "package_name": "chat.karachat.app", "sha256_cert_fingerprints": ["$FP"] }
  }
]
EOF
echo "Built $OUT/download/karachat.apk (SHA256 $FP)"
