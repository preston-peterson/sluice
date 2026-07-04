#!/usr/bin/env bash
# Regenerate the doc screenshots (docs/images/*.png) from the mockups in docs/images/src/.
# The desktop mock links the app's REAL stylesheet (copied in at render time) so it stays faithful
# to the actual UI. All data in the mockups is example/RFC-5737 only — never real hosts/IPs (PII).
#
# Needs ungoogled-chromium (flatpak: io.github.ungoogled_software.ungoogled_chromium).
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=docs/images/src; OUT=docs/images
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
cp "$SRC/tui.html" "$SRC/desktop.html" "$WORK/"
cp crates/sluice-ui/frontend/style.css "$WORK/style.css"   # keep the desktop mock in sync with the app
CHROME=(flatpak run --filesystem="$WORK" io.github.ungoogled_software.ungoogled_chromium)
"${CHROME[@]}" --headless --no-sandbox --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
  --window-size=980,498  --screenshot="$OUT/tui.png"     "file://$WORK/tui.html"     >/dev/null 2>&1 || true
"${CHROME[@]}" --headless --no-sandbox --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
  --window-size=1100,720 --screenshot="$OUT/desktop.png" "file://$WORK/desktop.html" >/dev/null 2>&1 || true
echo "rendered $OUT/{tui,desktop}.png"
