#!/bin/sh
# Sluice .deb pre-remove — stop + disable the engine on package removal (NOT on upgrade; the
# new postinst restarts it). Stopping tears down the nftables table, reopening inbound. POSIX sh.
set -e

if [ "$1" = remove ] || [ "$1" = deconfigure ] || [ "$1" = purge ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now sluice-lockdown.service >/dev/null 2>&1 || true
    systemctl disable --now sluice-engine.service >/dev/null 2>&1 || true
  fi
  # Stopping the engine may have armed the fail-closed table via ExecStopPost — clear it so removing
  # Sluice never leaves the network locked with no engine left to manage it (#27). The binary still
  # exists at prerm time (files aren't removed yet).
  /usr/lib/sluice/sluice-engine lockdown clear >/dev/null 2>&1 || true
fi

exit 0
