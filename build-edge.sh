#!/bin/bash
# Fillr Edge Builder
# Builds a production Edge Add-ons package from ./chrome WITHOUT touching the Chrome build.
# Output: dist/edge/ (unpacked, for edge://extensions) and fillr-edge-v<version>.zip (for Partner Center)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT="$SCRIPT_DIR/chrome"
OUT_DIR="$SCRIPT_DIR/dist/edge"

command -v node >/dev/null || { echo "❌ node is required"; exit 1; }
command -v zip  >/dev/null || { echo "❌ zip is required"; exit 1; }

VERSION=$(node -p "require('$EXT/manifest.json').version")
OUTPUT_ZIP="$SCRIPT_DIR/fillr-edge-v$VERSION.zip"

FILES=(background.js content.js matcher.js popup.html popup.js styles.css env.js icons)

for f in "${FILES[@]}" manifest.json; do
  [ -e "$EXT/$f" ] || { echo "❌ Missing: chrome/$f"; exit 1; }
done

# Guard: never ship a dev backend URL
if grep -Eq "localhost|127\.0\.0\.1" "$EXT/env.js"; then
  echo "❌ chrome/env.js points to a local URL. Set the production API_URL before building."
  exit 1
fi

rm -rf "$OUT_DIR" "$OUTPUT_ZIP"
mkdir -p "$OUT_DIR"

for f in "${FILES[@]}"; do
  cp -r "$EXT/$f" "$OUT_DIR/"
done
node "$SCRIPT_DIR/scripts/make-edge-manifest.js" "$EXT/manifest.json" "$OUT_DIR/manifest.json"

# Guard: dev hosts must be gone
if grep -Eq "localhost|127\.0\.0\.1" "$OUT_DIR/manifest.json"; then
  echo "❌ Dev host still present in Edge manifest"; exit 1
fi

(cd "$OUT_DIR" && zip -r -q "$OUTPUT_ZIP" . -x "*.DS_Store")

echo ""
echo "✅ Edge package ready"
echo "   Unpacked: $OUT_DIR   (edge://extensions → Developer mode → Load unpacked)"
echo "   ZIP:      $OUTPUT_ZIP ($(du -h "$OUTPUT_ZIP" | cut -f1))"
