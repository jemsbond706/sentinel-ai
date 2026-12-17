#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
: "${SDK:?Android SDK is required}"
BT=$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)
PLATFORM="$SDK/platforms/android-35/android.jar"
if [[ ! -f "$PLATFORM" ]]; then PLATFORM=$(find "$SDK/platforms" -name android.jar | sort -V | tail -1); fi
[[ -f "$PLATFORM" && -x "$BT/aapt2" && -x "$BT/d8" && -x "$BT/zipalign" && -x "$BT/apksigner" ]]
rm -rf out; mkdir -p out/classes out/dex
"$BT/aapt2" link -I "$PLATFORM" --manifest AndroidManifest.xml -o out/base.apk
javac -source 8 -target 8 -bootclasspath "$PLATFORM" -d out/classes $(find src -name '*.java')
jar cf out/classes.jar -C out/classes .
"$BT/d8" --min-api 23 --lib "$PLATFORM" --output out/dex out/classes.jar
zip -j out/base.apk out/dex/classes.dex
"$BT/zipalign" -f -p 4 out/base.apk out/aligned.apk
keytool -genkeypair -keystore out/debug.jks -storepass android -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 -dname 'CN=AI Studio Debug, O=NAZAR, C=UZ' -noprompt
"$BT/apksigner" sign --ks out/debug.jks --ks-pass pass:android --key-pass pass:android --out out/AI-Studio-debug.apk out/aligned.apk
"$BT/apksigner" verify --verbose out/AI-Studio-debug.apk
