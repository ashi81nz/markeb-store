#!/bin/bash
# Markeb Store 1.0 (versionCode 64) - Gradle-free manual build
# Two editions from the same source:
#   EDITION=user (default) package com.michael.githubstore
#     Normal user app: developer registration/tools completely hidden.
#   EDITION=dev            package com.michael.githubstore.dev
#     Owner-only developer edition (installs beside the user edition):
#     developer dashboard, notifications, channel tools, stats, recovery.
# Example release builds:
#   RELEASE=1 EDITION=user ./build.sh   -> apk/markeb-store-release.apk
#   RELEASE=1 EDITION=dev  ./build.sh   -> apk/markeb-store-dev-release.apk
# Requires: JDK 17 and Android SDK (build-tools + a platform, android-34 preferred)
set -euo pipefail
cd "$(dirname "$0")"

if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  export PATH="$JAVA_HOME/bin:$PATH"
elif command -v javac >/dev/null 2>&1; then
  :
else
  echo "ERROR: JDK 17 not found. Install it and/or set JAVA_HOME." >&2
  exit 1
fi

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for candidate in "$HOME/Android/sdk" "$HOME/Library/Android/sdk" "$HOME/android-sdk"; do
    if [ -d "$candidate" ]; then SDK="$candidate"; break; fi
  done
fi
if [ -z "$SDK" ] || [ ! -d "$SDK" ]; then
  echo "ERROR: Android SDK not found. Set ANDROID_HOME to your SDK folder." >&2
  exit 1
fi

BT="$SDK/build-tools/34.0.0"
if [ ! -x "$BT/aapt2" ]; then
  BT="$(ls -d "$SDK"/build-tools/*/ 2>/dev/null | sort -V | tail -1 || true)"
  BT="${BT%/}"
fi
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
if [ ! -f "$ANDROID_JAR" ]; then
  ANDROID_JAR="$(ls "$SDK"/platforms/*/android.jar 2>/dev/null | sort -V | tail -1 || true)"
fi
if [ -z "${BT:-}" ] || [ ! -x "$BT/aapt2" ] || [ -z "${ANDROID_JAR:-}" ] || [ ! -f "$ANDROID_JAR" ]; then
  echo "ERROR: Android SDK build-tools/platform not found under $SDK" >&2
  exit 1
fi
echo "Using SDK: $SDK"
echo "Using build-tools: $BT"
echo "Using android.jar: $ANDROID_JAR"

EDITION="${EDITION:-user}"
case "$EDITION" in
  user) PKG="com.michael.githubstore"; APP_LABEL="Markeb Store"; DEV_FLAG=false ;;
  dev)  PKG="com.michael.githubstore.dev"; APP_LABEL="Markeb Store Dev"; DEV_FLAG=true ;;
  *) echo "ERROR: EDITION must be user or dev" >&2; exit 1 ;;
esac
echo "Edition: $EDITION ($PKG)"

rm -rf gen classes dex apk compiled.zip .edition-build
mkdir -p gen classes dex apk .edition-build
# Variant copies: manifest/res/src adjusted for the edition so both
# editions can be installed side by side (package, provider authority,
# shortcuts target, app label, Edition flag). Source tree is untouched.
cp -r src res .edition-build/
cp AndroidManifest.xml .edition-build/
python3 - "$EDITION" "$PKG" "$APP_LABEL" "$DEV_FLAG" <<'PYEOF'
import pathlib, sys
edition, pkg, label, dev = sys.argv[1:5]
root = pathlib.Path(".edition-build")
man = root / "AndroidManifest.xml"
s = man.read_text()
s = s.replace('package="com.michael.githubstore"', f'package="{pkg}"')
s = s.replace('android:authorities="com.michael.githubstore.provider"',
              f'android:authorities="{pkg}.provider"')
man.write_text(s)
for f in (root / "res").rglob("*.xml"):
    t = f.read_text()
    t2 = t.replace('android:targetPackage="com.michael.githubstore"', f'android:targetPackage="{pkg}"')
    if f.name == "strings.xml":
        t2 = t2.replace(">Markeb Store<", f">{label}<")
    if t2 != t: f.write_text(t2)
for f in (root / "src").rglob("*.java"):
    t = f.read_text()
    t2 = t.replace('"com.michael.githubstore.provider"', f'"{pkg}.provider"')
    t2 = t2.replace("content://com.michael.githubstore.provider",
                    f"content://{pkg}.provider")
    t2 = t2.replace('"com.michael.githubstore.STOP_DOWNLOADS"',
                    f'"{pkg}.STOP_DOWNLOADS"')
    if t2 != t: f.write_text(t2)
ed = root / "src/com/michael/githubstore/Edition.java"
t = ed.read_text()
t = t.replace("DEVELOPER_EDITION = false", f"DEVELOPER_EDITION = {dev}")
t = t.replace('NAME = "user"', f'NAME = "{edition}"')
ed.write_text(t)
PYEOF

grep -q "package=\"$PKG\"" .edition-build/AndroidManifest.xml || { echo "ERROR: edition package not applied" >&2; exit 1; }
grep -q "DEVELOPER_EDITION = $DEV_FLAG" .edition-build/src/com/michael/githubstore/Edition.java || { echo "ERROR: edition flag not applied" >&2; exit 1; }
echo "== aapt2 compile =="
"$BT/aapt2" compile --dir .edition-build/res -o compiled.zip

echo "== aapt2 link =="
"$BT/aapt2" link \
  -o apk/app-unaligned.apk \
  -I "$ANDROID_JAR" \
  --manifest .edition-build/AndroidManifest.xml \
  -A assets \
  --java gen \
  --custom-package com.michael.githubstore \
  --min-sdk-version 21 \
  --target-sdk-version 34 \
  --version-code 64 \
  --version-name 1.0 \
  compiled.zip

echo "== javac =="
SOURCES_LIST="$(mktemp)"
trap 'rm -f "$SOURCES_LIST"' EXIT
find .edition-build/src gen -name '*.java' > "$SOURCES_LIST"
javac -encoding UTF-8 -source 17 -target 17 \
  -cp "$ANDROID_JAR" \
  -d classes \
  @"$SOURCES_LIST"

echo "== d8 =="
find classes -name '*.class' -print0 | xargs -0 "$BT/d8" --lib "$ANDROID_JAR" --min-api 21 --output dex

echo "== add dex =="
(cd apk && zip -q app-unaligned.apk -j ../dex/classes.dex)

echo "== zipalign =="
"$BT/zipalign" -f -p 4 apk/app-unaligned.apk apk/app-aligned.apk

echo "== keystore =="
# Two modes:
#  - Default (debug): uses/generates debug.keystore for local testing only.
#    A newly generated keystore has a different signature, so its APK will
#    NOT install over a build signed with another key.
#  - RELEASE=1: mandatory developer-owned keystore supplied out-of-tree via
#    RELEASE_KEYSTORE / RELEASE_KEY_ALIAS / RELEASE_STORE_PASSWORD /
#    RELEASE_KEY_PASSWORD. No keystore is generated; passwords are passed
#    to apksigner through 0600 temp files, never on the command line.
# Never commit a private keystore or passwords to a public repository.
if [ "$EDITION" = "dev" ]; then OUT_APK="apk/markeb-store-dev-debug.apk";
else OUT_APK="apk/markeb-store-debug.apk"; fi
if [ "${RELEASE:-0}" = "1" ]; then
  : "${RELEASE_KEYSTORE:?Set RELEASE_KEYSTORE to your private release keystore path.}"
  : "${RELEASE_KEY_ALIAS:?Set RELEASE_KEY_ALIAS to your release key alias.}"
  : "${RELEASE_STORE_PASSWORD:?Set RELEASE_STORE_PASSWORD in your shell environment.}"
  : "${RELEASE_KEY_PASSWORD:?Set RELEASE_KEY_PASSWORD in your shell environment.}"
  if [ ! -r "$RELEASE_KEYSTORE" ]; then
    echo "ERROR: Release keystore is not readable." >&2; exit 1
  fi
  case "$(cd "$(dirname "$RELEASE_KEYSTORE")" && pwd)/$(basename "$RELEASE_KEYSTORE")" in
    "$PWD"/*) echo "ERROR: Keep the private keystore outside the source tree." >&2; exit 1 ;;
  esac
  KS_PASS_FILE="$(mktemp)"; KEY_PASS_FILE="$(mktemp)"
  chmod 600 "$KS_PASS_FILE" "$KEY_PASS_FILE"
  trap 'rm -f "$SOURCES_LIST" "$KS_PASS_FILE" "$KEY_PASS_FILE"' EXIT
  printf '%s' "$RELEASE_STORE_PASSWORD" > "$KS_PASS_FILE"
  printf '%s' "$RELEASE_KEY_PASSWORD" > "$KEY_PASS_FILE"
  if [ "$EDITION" = "dev" ]; then OUT_APK="apk/markeb-store-dev-release.apk";
  else OUT_APK="apk/markeb-store-release.apk"; fi
  echo "== apksigner sign (release) =="
  "$BT/apksigner" sign \
    --ks "$RELEASE_KEYSTORE" \
    --ks-key-alias "$RELEASE_KEY_ALIAS" \
    --ks-pass "file:$KS_PASS_FILE" \
    --key-pass "file:$KEY_PASS_FILE" \
    --out "$OUT_APK" \
    apk/app-aligned.apk
else
  if [ ! -f debug.keystore ]; then
    keytool -genkeypair -v \
      -keystore debug.keystore \
      -alias androiddebugkey \
      -keyalg RSA -keysize 2048 -validity 10000 \
      -storepass android -keypass android \
      -dname "CN=Android Debug,O=Android,C=US"
  fi
  echo "== apksigner sign (debug) =="
  "$BT/apksigner" sign \
    --ks debug.keystore \
    --ks-pass pass:android \
    --key-pass pass:android \
    --out "$OUT_APK" \
    apk/app-aligned.apk
fi

echo "== verify =="
"$BT/apksigner" verify --verbose "$OUT_APK"
"$BT/aapt2" dump badging "$OUT_APK" | head -5 || true
ls -la "$OUT_APK"
echo "BUILD_OK: $OUT_APK"

