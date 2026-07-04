#!/usr/bin/env bash
# Build the LEAN server package: `sluice-server` — the root enforcement engine + the terminal client
# (sluice-tui) + the CLI (sluice-rule). No desktop app, no Tauri, NO WebKit dependency — for headless
# servers driven over SSH. The desktop app ships separately as `sluice-firewall` (the two conflict).
#
# Built with dpkg-deb from a staged tree (Tauri's bundler is GUI-centric, so it isn't used here). It
# reuses the SAME rollback-safe engine maintainer scripts as the combined package — their desktop /
# extension steps self-skip when those files aren't present, so they behave correctly on a server.
#
# Usage: scripts/package-server.sh   (or `just package-server`)  → dist/sluice-server_<ver>_amd64.deb
set -euo pipefail

GREEN=$'\e[32m'; CYAN=$'\e[36m'; RESET=$'\e[0m'
cd "$(dirname "$0")/.."

VERSION="$(tr -d ' \n' < VERSION)"
ARCH="amd64"
PKG="sluice-server"
DEB="dist/${PKG}_${VERSION}_${ARCH}.deb"

echo -e "${CYAN}Building ${PKG} ${VERSION}${RESET}"

# 1. Engine — eBPF object (nightly, via engine/'s pinned toolchain) + the loader (builds sluice-rule too).
command -v bpf-linker >/dev/null 2>&1 || { echo "bpf-linker required to build the eBPF object: cargo install bpf-linker" >&2; exit 1; }
echo -e "${CYAN}==>${RESET} Building the engine (eBPF object + loader + sluice-rule)"
( cd engine/ebpf && cargo build --release )
( cd engine/loader && cargo build --release )

# 2. TUI — root workspace / stable.
echo -e "${CYAN}==>${RESET} Building sluice-tui"
cargo build --release -p sluice-tui

# 3. Stage the package tree.
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
install -Dm0755 engine/loader/target/release/sluice-engine                "$STAGE/usr/lib/sluice/sluice-engine"
install -Dm0644 engine/ebpf/target/bpfel-unknown-none/release/sluice-ebpf "$STAGE/usr/lib/sluice/sluice-ebpf"
install -Dm0644 engine/sluice-engine.service                              "$STAGE/usr/lib/systemd/system/sluice-engine.service"
install -Dm0644 engine/sluice-lockdown.service                            "$STAGE/usr/lib/systemd/system/sluice-lockdown.service"
install -Dm0755 target/release/sluice-tui                                 "$STAGE/usr/bin/sluice-tui"
install -Dm0755 engine/loader/target/release/sluice-rule                  "$STAGE/usr/bin/sluice-rule"

# Debian copyright (policy) — GPL-3.0-or-later, full text in common-licenses.
install -Dm0644 /dev/stdin "$STAGE/usr/share/doc/${PKG}/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: sluice
Source: https://github.com/preston-peterson/sluice

Files: *
Copyright: 2026 The Sluice authors
License: GPL-3.0-or-later
 This program is free software: you can redistribute it and/or modify it under
 the terms of the GNU General Public License as published by the Free Software
 Foundation, either version 3 of the License, or (at your option) any later
 version. On Debian systems the full text of the GNU General Public License
 version 3 is in /usr/share/common-licenses/GPL-3.
EOF

# 4. Maintainer scripts — the combined package's engine-focused ones (desktop steps self-skip).
mkdir -p "$STAGE/DEBIAN"
install -m0755 crates/sluice-ui/deb/preinst.sh  "$STAGE/DEBIAN/preinst"
install -m0755 crates/sluice-ui/deb/postinst.sh "$STAGE/DEBIAN/postinst"
install -m0755 crates/sluice-ui/deb/prerm.sh    "$STAGE/DEBIAN/prerm"
install -m0755 crates/sluice-ui/deb/postrm.sh   "$STAGE/DEBIAN/postrm"

# 5. Control.
INSTALLED_KB=$(du -sk "$STAGE/usr" | cut -f1)
cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG}
Version: ${VERSION}
Architecture: ${ARCH}
Maintainer: Preston <preston-peterson@users.noreply.github.com>
Installed-Size: ${INSTALLED_KB}
Depends: nftables
Conflicts: sluice-firewall
Section: admin
Priority: optional
Homepage: https://github.com/preston-peterson/sluice
Description: Sluice — headless application firewall (engine + terminal client)
 The root eBPF cgroup/connect + nftables enforcement engine, plus the terminal
 UI (sluice-tui) and CLI (sluice-rule) to drive it over SSH. No desktop and no
 WebKit dependency — for servers. The desktop app ships separately as the
 sluice-firewall package (the two cannot be installed together).
EOF

# 5b. md5sums for the installed files (dpkg/apt integrity metadata).
( cd "$STAGE" && find usr -type f -print0 | xargs -0 md5sum > DEBIAN/md5sums )

# 6. Build the .deb + its checksum.
mkdir -p dist
dpkg-deb --root-owner-group --build "$STAGE" "$DEB" >/dev/null
( cd dist && sha256sum "$(basename "$DEB")" > "$(basename "$DEB").sha256" )
echo -e "  ${GREEN}✓${RESET} $DEB"
echo -e "  ${GREEN}✓${RESET} ${DEB}.sha256"
