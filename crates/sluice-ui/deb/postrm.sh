#!/bin/sh
# Sluice .deb post-remove — reload systemd after dpkg drops the unit; on purge, remove the
# installer-written config. The rule store (/var/lib/sluice) is intentionally KEPT so an
# accidental purge doesn't wipe your firewall rules; remove it by hand if you really want to. POSIX sh.
set -e

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

if [ "$1" = purge ]; then
  # /etc/sluice + /var/lib/sluice are SHARED by the desktop (sluice-firewall) and server
  # (sluice-server) packages. Only drop the shared config if the OTHER package isn't still
  # installed — otherwise purging one would break the engine's owner-uid for the one you kept.
  if dpkg-query -W -f='${Status}\n' sluice-firewall sluice-server 2>/dev/null \
       | grep -q '^install ok installed$'; then
    echo "sluice: purged, but kept shared config (/etc/sluice) — the other Sluice package still uses it."
  else
    rm -f /etc/sluice/engine.env
    rmdir /etc/sluice 2>/dev/null || true
    echo "sluice: purged. Kept /var/lib/sluice (your rules) — 'sudo rm -rf /var/lib/sluice' to remove."
  fi
fi

exit 0
