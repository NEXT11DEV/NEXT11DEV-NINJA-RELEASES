#!/usr/bin/env bash
set -euo pipefail

# Sign the original Ninja IPA with the requesting user's own Apple credentials.
# Required environment:
#   IPA_PATH, P12_PATH, PROFILE_PATH, P12_PASSWORD, OUTPUT_PATH
# Optional:
#   EXPECTED_BUNDLE_ID (defaults to com.ninja.engine.ios)

: "${IPA_PATH:?IPA_PATH is required}"
: "${P12_PATH:?P12_PATH is required}"
: "${PROFILE_PATH:?PROFILE_PATH is required}"
: "${OUTPUT_PATH:?OUTPUT_PATH is required}"
: "${P12_PASSWORD-}"
EXPECTED_BUNDLE_ID="${EXPECTED_BUNDLE_ID:-com.ninja.engine.ios}"

for file in "$IPA_PATH" "$P12_PATH" "$PROFILE_PATH"; do
  [[ -s "$file" ]] || { echo "Required input missing or empty: $file" >&2; exit 2; }
done
command -v security >/dev/null
command -v codesign >/dev/null
command -v ditto >/dev/null
command -v plutil >/dev/null

WORK="$(mktemp -d)"
KEYCHAIN="$WORK/signing.keychain-db"
KEYCHAIN_PASSWORD="$(openssl rand -hex 24)"
cleanup() {
  security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security set-keychain-settings -lut 900 "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import "$P12_PATH" -k "$KEYCHAIN" -P "$P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security list-keychains -d user -s "$KEYCHAIN"

mkdir "$WORK/unpacked"
ditto -x -k "$IPA_PATH" "$WORK/unpacked"
APP="$(find "$WORK/unpacked/Payload" -maxdepth 1 -type d -name '*.app' -print -quit)"
[[ -n "$APP" && -d "$APP" ]] || { echo "IPA does not contain Payload/*.app" >&2; exit 3; }
BUNDLE_ID=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")
[[ "$BUNDLE_ID" == "$EXPECTED_BUNDLE_ID" ]] || {
  echo "Unexpected bundle identifier: $BUNDLE_ID (expected $EXPECTED_BUNDLE_ID)" >&2
  exit 4
}

security cms -D -i "$PROFILE_PATH" > "$WORK/profile.plist"
/usr/libexec/PlistBuddy -c 'Print :UUID' "$WORK/profile.plist" >/dev/null
PROFILE_APP_ID=$(/usr/libexec/PlistBuddy -c 'Print :Entitlements:application-identifier' "$WORK/profile.plist")
PROFILE_TEAM=$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$WORK/profile.plist")
/usr/bin/python3 - "$WORK/profile.plist" "$WORK/profile-certs" <<'PY'
import datetime, hashlib, pathlib, plistlib, sys
profile_path = pathlib.Path(sys.argv[1])
cert_dir = pathlib.Path(sys.argv[2])
cert_dir.mkdir(parents=True, exist_ok=True)
with profile_path.open("rb") as f:
    profile = plistlib.load(f)
expiry = profile.get("ExpirationDate")
if not expiry or expiry.replace(tzinfo=datetime.timezone.utc) <= datetime.datetime.now(datetime.timezone.utc):
    raise SystemExit("Provisioning profile is expired or has no expiration date")
if not profile.get("ProvisionsAllDevices") and not profile.get("ProvisionedDevices"):
    raise SystemExit("Profile cannot install over the air; use an Ad Hoc or Enterprise profile")
certs = profile.get("DeveloperCertificates") or []
if not certs:
    raise SystemExit("Provisioning profile contains no developer certificates")
for index, cert in enumerate(certs):
    (cert_dir / (str(index) + ".der")).write_bytes(cert)
PY
case "$PROFILE_APP_ID" in
  "$PROFILE_TEAM.$EXPECTED_BUNDLE_ID") ;;
  "$PROFILE_TEAM."*)
    PROFILE_SUFFIX="${PROFILE_APP_ID#"$PROFILE_TEAM."}"
    if [[ "$PROFILE_SUFFIX" != "*" ]]; then
      case "$EXPECTED_BUNDLE_ID" in
        "$PROFILE_SUFFIX") ;;
        "$PROFILE_SUFFIX".*) ;;
        *) echo "Provisioning profile wildcard does not cover the expected app identifier" >&2; exit 6 ;;
      esac
    fi
    ;;
  *) echo "Provisioning profile does not authorize the expected app identifier" >&2; exit 6 ;;
esac
cp "$PROFILE_PATH" "$APP/embedded.mobileprovision"

# Use the entitlements carried by the supplied provisioning profile. The profile
# is the authority for application-identifier, team identifier and capabilities.
/usr/libexec/PlistBuddy -x -c 'Print :Entitlements' "$WORK/profile.plist" > "$WORK/entitlements.plist"
/usr/libexec/PlistBuddy -c "Set :application-identifier $PROFILE_TEAM.$EXPECTED_BUNDLE_ID" "$WORK/entitlements.plist"
IDENTITY_LINE="$(security find-identity -v -p codesigning "$KEYCHAIN" | awk '/[0-9A-F]{40}/ {print; exit}')"
IDENTITY="$(printf '%s\n' "$IDENTITY_LINE" | awk -F '"' '{print $2}')"
IDENTITY_SHA1="$(printf '%s\n' "$IDENTITY_LINE" | awk '{print toupper($2)}')"
[[ -n "$IDENTITY" && "$IDENTITY_SHA1" =~ ^[0-9A-F]{40}$ ]] || { echo "No valid code-signing identity found in the supplied P12" >&2; exit 5; }
printf '%s\n' "$IDENTITY_SHA1" > "$WORK/identity.sha1"
/usr/bin/python3 - "$WORK/profile-certs" "$WORK/identity.sha1" <<'PY'
import hashlib, pathlib, sys
cert_dir = pathlib.Path(sys.argv[1])
identity = pathlib.Path(sys.argv[2]).read_text().strip().upper()
allowed = {hashlib.sha1(path.read_bytes()).hexdigest().upper() for path in cert_dir.glob("*.der")}
if identity not in allowed:
    raise SystemExit("The P12 signing certificate is not included in the supplied provisioning profile")
PY

# Sign loose dynamic libraries first; bundle signatures are applied afterwards.
while IFS= read -r dylib; do
  codesign --force --sign "$IDENTITY" --keychain "$KEYCHAIN" --timestamp=none "$dylib"
done < <(find "$APP" -type f -name '*.dylib' | sort -r)

# Sign nested frameworks/extensions before the main app.
while IFS= read -r nested; do
  codesign --force --sign "$IDENTITY" --keychain "$KEYCHAIN" --timestamp=none --generate-entitlement-der "$nested"
done < <(find "$APP" \( -name '*.framework' -o -name '*.appex' -o -name '*.xpc' -o -name '*.dylib' -o -name '*.app' \) -type d ! -path "$APP" | sort -r)

codesign --force --sign "$IDENTITY" --keychain "$KEYCHAIN" --entitlements "$WORK/entitlements.plist" --timestamp=none --generate-entitlement-der "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"
mkdir -p "$(dirname "$OUTPUT_PATH")"
ditto -c -k --sequesterRsrc --keepParent "$WORK/unpacked/Payload" "$OUTPUT_PATH"
unzip -t "$OUTPUT_PATH" >/dev/null
echo "SIGNED_IPA=$OUTPUT_PATH"
echo "BUNDLE_ID=$BUNDLE_ID"
