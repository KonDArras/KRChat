#!/usr/bin/env bash
# Build the Android app: a Bubblewrap TWA that opens the site full screen.
# Run in WSL: scripts/build-apk.sh
#   in:  android/twa-manifest.json (committed: host, package id, name, colours, icons)
#   out: frontend/public/download/karachat.apk and frontend/public/.well-known/assetlinks.json (both committed;
#        the next deploy ships them)
# Tools and the signing key live outside the repo, in the folder you name in KC_ANDROID_DIR:
#   jdk/  sdk/  bw/   Temurin JDK 17, Android SDK (build-tools 36.1.0, platforms;android-36), @bubblewrap/cli 1.23.0.
#   keys/             karachat.keystore + password (the first run creates them)
# BACK UP keys/: another key breaks assetlinks.json for installed apps and blocks updates over them.
# Rebuild only when the name, icon, colours or URL change; web deploys update the app by themselves.
# Raise appVersionCode in the manifest for each rebuild, or Android refuses to install it over the old one.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
T=${KC_ANDROID_DIR:?set it to a private folder outside this repo, with the tools listed at the top of this file}
KEYS="$T/keys"
WORK="$T/twa" # the generated Gradle project, rebuilt from the manifest every time
export JAVA_HOME="$T/jdk" PATH="$T/jdk/bin:$PATH"

[[ -x "$T/bw/node_modules/.bin/bubblewrap" ]] || { echo "ERROR: install the tools first (see the top of $0)." >&2; exit 1; }
mkdir -p ~/.bubblewrap
echo "{\"jdkPath\":\"$T/jdk\",\"androidSdkPath\":\"$T/sdk\"}" >~/.bubblewrap/config.json

if [[ ! -f "$KEYS/karachat.keystore" ]]; then
  mkdir -p "$KEYS" && chmod 700 "$KEYS"
  head -c 24 /dev/urandom | base64 | tr -d '/+=' >"$KEYS/password"
  chmod 600 "$KEYS/password"
  keytool -genkeypair -keystore "$KEYS/karachat.keystore" -alias karachat -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass:file "$KEYS/password" -dname "CN=KaraChat"
  echo ">>> New signing key in $KEYS. Back that folder up now."
fi
export BUBBLEWRAP_KEYSTORE_PASSWORD BUBBLEWRAP_KEY_PASSWORD
BUBBLEWRAP_KEYSTORE_PASSWORD=$(cat "$KEYS/password")
BUBBLEWRAP_KEY_PASSWORD=$BUBBLEWRAP_KEYSTORE_PASSWORD

rm -rf "$WORK" && mkdir -p "$WORK"
sed "s#\"KEYSTORE\"#\"$KEYS/karachat.keystore\"#" "$REPO/android/twa-manifest.json" >"$WORK/twa-manifest.json"
cd "$WORK"
"$T/bw/node_modules/.bin/bubblewrap" update --skipVersionUpgrade --manifest=./twa-manifest.json
"$T/bw/node_modules/.bin/bubblewrap" build --skipPwaValidation --manifest=./twa-manifest.json
mkdir -p "$REPO/frontend/public/download" "$REPO/frontend/public/.well-known"
cp app-release-signed.apk "$REPO/frontend/public/download/karachat.apk"

# assetlinks.json comes from the same key that signed the APK, so the two can't drift.
FP=$(keytool -list -v -keystore "$KEYS/karachat.keystore" -alias karachat -storepass:env BUBBLEWRAP_KEYSTORE_PASSWORD |
  sed -n 's/^[[:space:]]*SHA256: //p')
PKG=$(node -p 'require(process.argv[1]).packageId' "$REPO/android/twa-manifest.json")
cat >"$REPO/frontend/public/.well-known/assetlinks.json" <<EOF
[
  {
    "relation": ["delegate_permission/common.handle_all_urls"],
    "target": { "namespace": "android_app", "package_name": "$PKG", "sha256_cert_fingerprints": ["$FP"] }
  }
]
EOF
echo "Built frontend/public/download/karachat.apk ($PKG, SHA256 $FP)"
