#!/usr/bin/env bash
# Sign and notarise the programs in a folder. Used by release.yml only.
# Added 2026-12-31 (Claude, for alvonellos). The certificate goes into a keychain
# that is deleted again, whatever happens.
set -euo pipefail
folder=$1
work=$(mktemp -d)
keychain="$work/signing.keychain-db"
trap 'security delete-keychain "$keychain" 2>/dev/null || true; rm -rf "$work"' EXIT
password=$(openssl rand -hex 24)
printf %s "$CERTIFICATE" | base64 --decode > "$work/certificate.p12"
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$work/certificate.p12" -k "$keychain" -P "$CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" > /dev/null
security list-keychains -d user -s "$keychain" login.keychain-db
for program in "$folder"/glorfindel*; do
  codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$IDENTITY" "$program"
  codesign --verify --strict "$program"
done
ditto -c -k "$folder" "$work/programs.zip"
xcrun notarytool submit "$work/programs.zip" --wait \
  --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD"
