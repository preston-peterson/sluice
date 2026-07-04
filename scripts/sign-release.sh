#!/usr/bin/env bash
# =============================================================================
# Sluice — sign the LOCALLY-built release .deb with the offline key, then publish.
# =============================================================================
# The .deb was built on this machine (scripts/package-release.sh) and staged in dist/, so you sign
# exactly what you built — nothing built on a remote runner. This is the one step that needs the
# key passphrase (paste works: Ctrl+Shift+V). The key never leaves this machine.
#
# Usage:  scripts/sign-release.sh <version>     # e.g. 0.1.13  (or v0.1.13)
# Needs:  minisign + the secret key (SLUICE_MINISIGN_KEY, default
#         ~/git/sluice-internal/sluice-minisign.key), and gh (authed).
# =============================================================================
set -euo pipefail
GREEN='\033[32m\033[1m'; CYAN='\033[36m\033[1m'; RED='\033[31m\033[1m'; RESET='\033[0m'
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
step() { echo -e "\n${CYAN}==>${RESET} $*"; }
die()  { echo -e "${RED}✗${RESET} $*" >&2; exit 1; }

VER="${1:?usage: sign-release.sh <version>  (e.g. 0.1.13)}"; VER="${VER#v}"; TAG="v${VER}"
PUB="$ROOT/crates/sluice-ui/sluice-release.pub"
SIGN_KEY="${SLUICE_MINISIGN_KEY:-$HOME/git/sluice-internal/sluice-minisign.key}"

command -v minisign >/dev/null 2>&1 || die "minisign is required (sudo apt install minisign)."
command -v gh >/dev/null 2>&1       || die "gh (GitHub CLI) is required."
[[ -f "$SIGN_KEY" ]]                || die "signing key not found: $SIGN_KEY (set SLUICE_MINISIGN_KEY)."

# Every local .deb for this version — the desktop package AND (if present) the lean server package.
mapfile -t DEBS < <(ls dist/*_"${VER}"_amd64.deb 2>/dev/null || true)
[[ ${#DEBS[@]} -gt 0 ]] || die "no local build dist/*_${VER}_amd64.deb — build it first: just release"
gh release view "$TAG" >/dev/null 2>&1 || die "no release $TAG — build the draft first: just release"

echo -e "${CYAN}Signing ${#DEBS[@]} package(s):${RESET} $(printf '%s ' "${DEBS[@]#dist/}")"
[[ ${#DEBS[@]} -gt 1 ]] && echo "  (you'll be prompted for the passphrase once per package)"

DESKTOP=()
SERVER=()
for DEB in "${DEBS[@]}"; do
  NAME="$(basename "$DEB")"
  step "Verifying ${NAME}'s checksum"
  ( cd dist && sha256sum -c "${NAME}.sha256" )

  step "Signing ${NAME} (enter the key passphrase)"
  minisign -Sm "$DEB" -s "$SIGN_KEY" -t "Sluice ${VER}"
  [[ -f "${DEB}.minisig" ]] || die "signing failed: no .minisig for ${NAME}."

  step "Verifying ${NAME}'s signature against the committed public key"
  minisign -Vm "$DEB" -p "$PUB" || die "signature did not verify against $PUB — refusing to publish."

  # Route by package: the headless server package must NOT land in the desktop version release.
  if [[ "$NAME" == sluice-server_* ]]; then
    SERVER+=("$DEB" "dist/${NAME}.sha256" "${DEB}.minisig")
  else
    DESKTOP+=("$DEB" "dist/${NAME}.sha256" "${DEB}.minisig")
  fi
done

# Desktop package -> the version release, published as the 'latest' — this is what the in-app updater
# reads (GET /releases/latest). It must contain ONLY the desktop .deb.
step "Publishing the desktop package to ${TAG} (latest)"
gh release upload "$TAG" "${DESKTOP[@]}" --clobber
gh release edit "$TAG" --draft=false --latest

# Server package -> a SEPARATE 'server-latest' PRERELEASE, deliberately kept off /releases/latest so
# the desktop updater never mistakes it for the app (GitHub excludes prereleases from 'latest').
if [[ ${#SERVER[@]} -gt 0 ]]; then
  step "Publishing the headless server package to the 'server-latest' prerelease"
  if gh release view server-latest >/dev/null 2>&1; then
    gh release upload server-latest "${SERVER[@]}" --clobber
  else
    gh release create server-latest "${SERVER[@]}" --prerelease \
      --title "Sluice — headless server package (latest)" \
      --notes "Signed lean sluice-server .deb (engine + sluice-tui + sluice-rule, no WebKit) for headless servers. Kept out of the versioned desktop releases so the desktop in-app updater never mistakes it for the app. Verify with the public key in SECURITY.md, then: sudo apt install ./sluice-server_*.deb"
  fi
  # Belt + suspenders: server stays a prerelease, and the desktop release stays THE latest.
  gh release edit server-latest --prerelease
  gh release edit "$TAG" --latest
fi

echo -e "\n${GREEN}Published ${TAG} (signed, built locally).${RESET} The in-app updater will now offer it."
[[ ${#SERVER[@]} -gt 0 ]] && echo -e "${GREEN}Server package published to the 'server-latest' prerelease.${RESET}"
