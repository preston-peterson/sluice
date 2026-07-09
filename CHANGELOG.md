# Changelog

All notable changes to **Sluice** are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

Nothing yet.

## [0.1.24] — 2026-07-09

### Added

- **Per-app bandwidth (#34).** Sluice can finally answer *"what's using my bandwidth right now?"* — it
  previously showed only **total** host throughput and **connection counts**, never per-app bytes. The
  engine now reads the kernel's per-flow byte counters (conntrack accounting) ~1×/sec and attributes
  them to the process that opened the connection. Three places surface it:
  - a **"Top apps now"** strip in the bandwidth dock — fixed height, so apps coming and going never
    shift the feed below it; its header collapses the strip while keeping the graph;
  - a new **Bandwidth** view in the left rail listing **every** app moving data, with live ↓/↑ rates,
    cumulative session totals, flow counts and sortable columns. **Expand an app to see where its bytes
    are going** — a browser proxies every tab through one process, so the destination (not the pid) is
    what identifies the traffic. Rows hold still while your pointer is over the table, so nothing slides
    out from under a click, and an **Expand all** toggle applies to apps that show up later too;
  - live **↓/s ↑/s columns** in the **Usage** view when grouping by app.

  Rates honour the bits/bytes preference. Attribution is by destination, so it's exact for the big
  consumers (a download, a stream, a game) but can misattribute when two apps talk to the *same*
  host:port — precise per-flow attribution is a later refinement. Observe-only: it reads kernel
  counters and changes nothing about enforcement, and it costs nothing while no window is watching.

## [0.1.23] — 2026-07-05

### Added

- **Name-rules now also match by SNI (E4.1b).** Name-rules (E4.1) previously followed a host only via
  plaintext DNS, so they missed hosts resolved over **DoH/DoT** or reached by a **hardcoded IP**. A new
  passive TLS-SNI snoop reads the server name from your outbound TLS ClientHellos (plaintext regardless
  of how the IP was found) and blocks a matched host's IP — so a name-rule catches it after its first
  connection, whatever resolved it. **Bonus for everyone:** connections that never appear in a DNS
  answer (DoH, hardcoded IPs) now show their **real hostname** in the feed instead of a bare IP.
  Read-only capture, no new lockout surface. (Limits: reactive — the first connection completes; an
  Encrypted ClientHello would hide the SNI. Inline first-connection blocking is a later addition.)

### Changed

- **The "auto-check for updates" setting is now stored by the engine-side app**, not the webview, so
  the choice reliably survives restarts (it was the only Setting kept in browser storage). Still off by
  default and disclosed (SEC-007).

## [0.1.22] — 2026-07-05

### Added

- **Block by hostname — name rules (E4.1).** A firewall rule can now target a **hostname** instead of a
  single IP: block `telemetry.example.com` (or `*.example.com`) once and Sluice keeps **every IP the
  name resolves to** blocked, following it as the host rotates across addresses — so a CDN/telemetry
  host that's a moving target by IP is no longer whack-a-mole. It's driven by the existing passive DNS
  snoop: creating a rule seeds from already-seen IPs and new resolutions are added live. Block it from
  the feed's decide dialog with the new **"This hostname — every IP it resolves to"** scope (the smart
  default when you block a telemetry host), or `sluice-rule block-host <host> [port]`; the rules panel
  shows the live IP count. Block-only and safelist-checked (a name that resolves to loopback can't
  strand you). **Limitation:** it catches hosts resolved via plaintext DNS — DoH/DoT and hardcoded IPs
  need SNI matching, a later addition.

## [0.1.21] — 2026-07-04

### Added

- **Opt-in fail-closed lockdown (#27).** A deliberately opt-in mode that **inverts** Sluice's
  "engine-down = open" default: when armed, a persistent nftables table (input **and** output
  `policy drop`) takes over whenever the engine isn't running — a crash, an explicit stop, or the
  pre-attach window at boot — so the network fails **closed** instead of wide open. Only loopback,
  established/related, ICMPv6, and your inbound allow-list survive, so a local console (and remote
  SSH, if allow-listed) can always recover. **Off by default**; toggle it in **Settings → Protection**
  (behind an explicit disclosure) or with `sluice-rule lockdown on|off|status`. Because it changes
  what stopping the engine means, recovery is `sudo sluice-engine lockdown off` (works with no engine
  running) or `sudo systemctl start sluice-engine`. Arming it with no TCP allow-list is refused to
  prevent a remote lockout; removing the package always clears the table.

## [0.1.20] — 2026-07-04

### Added

- **Lean server package (`sluice-server`).** A headless install with just the enforcement engine, the
  terminal client (`sluice-tui`), and the CLI (`sluice-rule`) — **no desktop app and no WebKit
  dependency** (`Depends: nftables` only). For servers driven over SSH; conflicts with the desktop
  `sluice-firewall` package (install one or the other). Published as a **signed** release asset
  (download it and `sudo apt install ./sluice-server_*.deb`), and buildable with `just package-server`.

### Fixed

- **Clearer in-app update.** The progress no longer looks frozen during install — the status shows
  each stage (downloading → verifying signature → verifying checksum → installing) and pulses through
  the ~30s dpkg step after you authorize, and on success a prominent **"installed — restart to apply"**
  banner appears immediately instead of leaving you to find an unlabeled button.

## [0.1.19] — 2026-07-04

### Added

- **Headless TUI (`sluice-tui`)** for servers and SSH — a terminal frontend that talks to the same
  engine over the same socket, no desktop needed. A live connection **Feed** and a **Rules** pane
  (`Tab` to switch): block a selected connection with **b** (or the whole host with **B**), remove a
  block with **u** (confirmed), toggle **public-network lockdown** with **p**, **filter** the feed
  with **/**, and **?** for all keys. `sluice-tui --plain` streams the feed as plain lines for piping
  (`sluice-tui --plain | grep -i block`). Ships in the package at `/usr/bin/sluice-tui`.

### Fixed

- **`sluice-rule inbound-set on` with no ports is refused** — it would enforce inbound with an empty
  allow-list, dropping every port including SSH (a remote lockout). Pass the ports to allow, or
  `--force` for a deliberate full lockdown.

## [0.1.18] — 2026-07-03

### Added

- **Public-network mode.** A one-click lockdown for untrusted networks (hotel/café/airport wifi):
  inbound goes default-deny with your allow-list **suspended, not changed** — nothing unsolicited
  gets in, while your own browsing, replies, and loopback keep working. It's an **always-visible
  header toggle** (🔓/🔒 **Public network**) so you can flip it in one click and never forget it's
  on; turning it off asks for confirmation and restores your exact prior posture. Also toggleable
  from the **Inbound** view.
- Default-deny inbound now always accepts **essential ICMPv6 neighbor discovery** (NS/NA/RA) — a
  default-deny input chain that drops NDP breaks IPv6 entirely.
- **"Restart to apply" banner.** After an update installs a newer package than the running app —
  e.g. an out-of-band `apt` upgrade, which restarts the engine but not the desktop window — a
  banner appears offering a one-click **Restart now**, so you're not silently left on the old GUI.

### Changed

- **Inbound broadcast/multicast is dropped silently, not logged.** mDNS/SSDP/DLNA/Plex discovery
  chatter was flooding the blocked-inbound feed (thousands of rows/hour on a busy LAN) and burying
  the unicast knocks that matter (a port scan, an SSH probe). It's still blocked — just no longer
  logged as a "blocked" event. An explicit allow-list entry still wins.

### Fixed

- **Feed search now matches IP addresses**, not just the process and resolved hostname — so
  searching `192.0.2.10` finds a connection even when the row displays a reverse-resolved name.

## [0.1.17] — 2026-07-02

### Added

- **Mark apps reviewed.** Clicking **Allow** now marks the app *reviewed/trusted* — under Sluice's
  default-allow model there's usually nothing to unblock, so Allow previously did nothing while
  implying it had. Reviewed apps drop the **NEW** badge (showing a quiet **✓ reviewed** marker
  instead), never fire new-app alerts (even after clearing history), and can be filtered with the
  new **Unreviewed** toolbar toggle; the Apps tab gets a per-app **Mark reviewed** switch. This is a
  triage layer only — firewall enforcement still comes solely from your block rules.

### Fixed

- **Quick Allow/Block from the Usage/Destinations drill-downs failed on named hosts** — it sent the
  hostname where the engine needs the destination IP. It now sends the IP, like the feed does.
- **Window controls could go unresponsive on GNOME 50 (Wayland).** The window's input region drifted
  out of sync with what was drawn, so minimize/maximize/close ignored clicks until a resize/maximize
  re-synced it. Sluice now runs on **XWayland** (`GDK_BACKEND=x11`) by default, which avoids the bug;
  set `GDK_BACKEND=wayland` to opt back into native Wayland.

### Changed

- **The bandwidth top-bar indicator is now part of Sluice.** The GNOME Shell indicator ships **inside
  the package** (no separate install) and is controlled from **Settings → Display → “Show bandwidth
  in the top bar”**. Turning it on enables the bundled extension **and hides Sluice's own tray icon**,
  so there's a single Sluice item in the top bar — the indicator's own menu switches units, picks the
  interface, and opens/quits Sluice. Takes effect after a log out/in (GNOME loads extensions at
  login). The indicator has a **text** or **sparkline** mode, **user-pickable up/down colours**
  (default download = blue, upload = green, matching the in-app graph), bold fixed-width rates that
  don't jitter, and a **logarithmic graph scale** (default on) so normal traffic stays visible next
  to spikes.

## [0.1.16] — 2026-07-02

### Fixed

- **Window controls unresponsive on Wayland (regression in 0.1.14).** Starting the window hidden and
  showing it later (added for start-at-login) tripped a WebKitGTK/Wayland quirk that left
  minimize/maximize/close laggy. The window is created visible again; start-at-login hides it to the
  tray *after* creation, so a later "Show" reuses the already-initialized (responsive) surface.

## [0.1.15] — 2026-07-02

### Fixed

- **UI could freeze after 0.1.14 ("Sluice Is Not Responding").** The per-app version lookup added in
  0.1.14 ran on the UI thread and shelled out to `dpkg`/`whatis`/`snap` for every app and security
  event — a busy Apps/Security view could stall the window. The lookup now runs off the main thread.
- **Duplicate Sluice windows / tray icons.** Sluice had no single-instance guard, so a second launch
  (app menu, login autostart, or the post-update restart) could start a **second** `sluice-ui`
  process. A second launch now just focuses the running window.

## [0.1.14] — 2026-07-02

### Added

- **Bandwidth indicator (GNOME Shell extension).** An optional top-bar network-throughput indicator
  under `extension/` — shows live down/up rates as **text** or a compact up/down **sparkline**
  (↓ green = download, ↑ blue = upload), with a menu to toggle it, switch units (bytes/bits), pick
  the interface, open Settings, and open or quit Sluice. Standalone: reads `/proc/net/dev` directly
  (no root, no network, no dependency on Sluice running). Install with `extension/install.sh`.
- **App version + richer Apps-tab detail.** Each app now shows its **version** — a pill next to the
  name on the Apps tab, and a Version line on the Security card — resolved locally from the owning
  package (dpkg) or Snap (no network). Expanding an app on the Apps tab now shows an **App info**
  block (path · version · package · description) above the hosts list, so an expanded app is
  genuinely informative instead of just a host list.
- **Start Sluice at login.** A new **Settings → Startup** toggle registers a per-user XDG autostart
  entry so the app launches straight to the tray when you log in (`sluice-ui --hidden`). Off by
  default, unprivileged. The engine (your firewall) already starts on boot independently — this is
  only the desktop window.

## [0.1.13] — 2026-07-02

### Fixed

- **Renamed the Debian package to `sluice-firewall`.** The bare `sluice` package name collided with
  an unrelated package in the Ubuntu archive, so a routine `apt upgrade` could silently replace the
  app. The package is now `sluice-firewall` and `Conflicts`/`Replaces` the old `sluice` name, so it
  displaces it cleanly on upgrade. The app itself is unchanged — still called **Sluice** in the menu,
  window, and docs.

## [0.1.12] — 2026-07-02

### Added

- **Engine update safety (automatic rollback).** If an update's new engine fails to start — e.g. the
  eBPF verifier rejects it on a newer kernel — Sluice now rolls back to the previous, known-good
  engine instead of leaving the firewall down. The package snapshots the current engine before
  upgrading and restores it if the new one doesn't attach `connect4`/`connect6` within ~15s; only the
  engine half rolls back (the desktop app stays updated). Recovery remains `sudo systemctl stop
  sluice-engine`.
- **Signed releases (tamper-resistant updates).** Release `.deb`s are now signed with an Ed25519
  (minisign) key held offline; the in-app updater verifies the signature against an embedded public
  key **before** installing and refuses an unsigned or tampered package — so it checks authenticity,
  not just the SHA-256. See SECURITY.md for the public key and a manual-verification command.
- **Visible timestamps.** Every feed row now shows when it happened (top-right; last-seen for
  coalesced rows, full date on hover), and the Usage/Apps/Destinations drill-down lines gained a
  last-seen time.
- **See blocked inbound in the feed.** When inbound enforcement drops a non-allowed incoming
  connection, it now shows as a red **blocked** inbound row instead of being invisible (an
  `nftables` log rule feeds an NFLOG reader in the engine — conntrack can't see drops). A new
  **Direction** filter (all / outbound / inbound) — folding in the old "hide inbound" toggle — pairs
  with the **Blocked** chip to isolate blocked inbound on a busy feed.

## [0.1.11] — 2026-06-30

### Changed

- The in-app updater's success state now **replaces** the Check/Update buttons with a highlighted
  "ready — restart to apply" line and a pulsing **Restart now** button, so it's clear the update
  applied and what to do next; after the restart the row returns to normal.

## [0.1.9] — 2026-06-30

### Added

- **In-app update (opt-in).** When Settings → Updates finds a newer release, an **Update now**
  button downloads that release's `.deb`, **verifies its SHA-256**, and installs it via polkit
  (`pkexec`) — user-confirmed — then offers to restart. It's off by default and remains the only
  feature that reaches the network (SEC-007); the privileged install goes through polkit, never as
  root (SEC-001). Integrity is checksum-verified against the GitHub release; signed artifacts are a
  planned follow-up.

## [0.1.8] — 2026-06-29

### Changed

- **One combined package — install with no build toolchain.** Sluice now ships as a single
  Debian package (`sluice`) containing *both* halves: the desktop UI and the **prebuilt** engine
  (eBPF object + loader) plus its systemd unit. `sudo apt install ./sluice_<version>_amd64.deb`
  installs the whole product and needs **no** Rust/nightly/`bpf-linker`/`protoc` — the engine
  ships prebuilt inside the package. Installing enables the root engine service; removing it stops
  the engine (reopening inbound) and cleans up. `apt purge` keeps your rule store
  (`/var/lib/sluice`) so it can't be wiped by accident.
- **Owner UID moved out of the systemd unit.** The user authorized to drive the engine over its
  control socket is now recorded in `/etc/sluice/engine.env` (resolved at install time) instead of
  being baked into the unit, so the unit is identical for packaged and from-source installs. Edit
  that file and `systemctl restart sluice-engine` to change it.
- **`./install.sh` is now the from-source path** and installs via the same combined `.deb`;
  `scripts/package-release.sh` builds the engine and bundles the prebuilt artifacts into the
  release `.deb`.

### Added

- `Recommends: nftables` on the package (used for inbound enforcement).

## [0.1.7] — 2026-06-28

### Added

- The installed version is now shown in the app header (top-right).

## [0.1.6] — 2026-06-28

### Added

- **Opt-in update check** (Settings → Updates): checks GitHub Releases for a newer version and
  shows it inline with a link to the notes. Off by default; when enabled it checks once at launch.
  This is the only network request Sluice makes — it's explicit and shows up in your own feed.
- **Release packaging** (`scripts/package-release.sh` / `just release`): builds the `.deb` + a
  SHA-256 checksum and can publish a GitHub release.

### Fixed

- The window could come up unresponsive (dead minimize/maximize/close and no input) on some
  Wayland systems. Sluice now disables WebKitGTK's DMABUF renderer at startup — the standard fix —
  so it launches normally without any environment tweaks.

## [0.1.5] — 2026-06-26

The first cut of Sluice: a desktop application firewall and network monitor for
Ubuntu (GNOME) that watches and controls **both outbound and inbound** traffic,
with a live decision feed and a two-click allow/block workflow. Enforcement runs
in a small root engine; the desktop app is unprivileged and never holds your
traffic by default.

### Added

#### Outbound firewall (in-kernel)

- **eBPF outbound enforcement for IPv4 and IPv6.** A `cgroup/connect` program
  denies outbound connections directly in the kernel from in-kernel rule maps,
  adding roughly a microsecond per connection. Every connection — allowed or
  blocked — is streamed up to the desktop app over a ring buffer.
- **Persistent, hot-reloaded rules.** Block rules (by destination IP, optionally
  scoped to a port) are saved to disk by the root engine and reconciled live, so
  your firewall posture survives restarts and reloads without dropping traffic.

#### Inbound control (nftables)

- **Inbound firewall with two postures.** Start in **observe** mode — see incoming
  connection attempts without changing anything — then switch to **enforce**, which
  installs a default-deny input policy plus an allow-list. Established/related and
  loopback traffic are always accepted, so enabling enforcement never breaks return
  traffic or local services.
- **Inbound view.** A dedicated view for incoming activity with an editable
  allow-list and per-port drill-down, so you can see what's knocking and decide
  what to let in.

#### Live feed

- **Coalesced live activity feed.** Connections are grouped and counted as they
  happen, so a busy machine stays readable.
- **Filters.** Free-text search plus verdict, protocol/category, and local-traffic
  filters narrow the feed to exactly what you're looking at.
- **Time-window views.** Switch between live, last hour, today, and 7-day windows.
- **Expandable row detail.** Each entry opens to show the process (pid/uid, path,
  name, command line), source and destination, protocol, the verdict and why,
  destination country (offline geo lookup), and on-demand reverse DNS.
- **Process explainer.** A local-only "what is this?" lookup helps you recognize an
  unfamiliar process without leaving the app.
- **Project grouping.** Activity is grouped by the launching application, with
  collapsible sections and aggregate summaries.
- **Hostnames and container labels.** A passive DNS observer labels destinations
  with their hostnames, and containerized processes are tagged with their container
  name.

#### Decide in place

- **Two-click allow/block.** Act on any connection with a scope × duration picker,
  a confirmation step, and a critical-host safelist that refuses to block loopback
  or other essential destinations.
- **Rules panel.** Review and remove your active firewall rules in one place.

#### Views and insights

- **Apps and Destinations.** Permission-style panels that show each app's and each
  destination's real rule posture, with allow/block right there.
- **Usage.** A top-talkers view ranking the most-active hosts or apps for a chosen
  window, with an allowed/blocked split, sortable columns, search, and per-row
  drill-down.
- **Security.** An event log of security-relevant events with severity, search,
  per-event detail, and a clear action.

#### Desktop integration

- **System tray and notifications.** A tray icon (show/quit; closing hides to tray)
  and desktop notifications for new apps and engine status changes.
- **Engine-status indicator.** See at a glance whether the engine is connected.
- **Live bandwidth graph.** A real-time total throughput graph (in/out) with a
  selectable window and a bits/bytes unit toggle, fed by an unprivileged local
  sampler.
- **Persisted history.** Resolved feed activity is stored locally in SQLite so the
  feed survives restarts; it's user-clearable.

#### Install

- **One-command installer.** `./install.sh` builds and installs both halves — the
  root engine as a systemd service and the per-user desktop app — pulling in the
  build toolchain as needed. `./uninstall.sh` removes everything.
- **Debian package.** A `.deb` bundle installs the desktop app, its launcher, and
  its icons.

### Security

- **Privilege split.** Only the engine runs as root and does the privileged work;
  the desktop app is fully unprivileged, runs as your user, and makes no network
  calls of its own.
- **Hardened engine socket.** The engine serves the UI over a Unix socket with a
  `0700` directory and a `0600` socket, gated by peer-credential checks to the
  owner's user (or root).
- **Quiet by default.** Sluice doesn't phone home; it stays quiet in its own feed.
- **Safe by default, no lockout.** The default posture is monitor — connections are
  never held — and the engine is default-allow with a denylist, so there's no way
  to lock yourself out. Recovery is always `sudo systemctl stop sluice-engine`.
- **Local data at rest.** History and configuration are stored with `0600`
  permissions in a `0700` directory.

[Unreleased]: https://github.com/preston-peterson/sluice/compare/v0.1.24...HEAD
[0.1.24]: https://github.com/preston-peterson/sluice/compare/v0.1.23...v0.1.24
[0.1.23]: https://github.com/preston-peterson/sluice/compare/v0.1.22...v0.1.23
[0.1.22]: https://github.com/preston-peterson/sluice/compare/v0.1.21...v0.1.22
[0.1.21]: https://github.com/preston-peterson/sluice/compare/v0.1.20...v0.1.21
[0.1.20]: https://github.com/preston-peterson/sluice/compare/v0.1.19...v0.1.20
[0.1.19]: https://github.com/preston-peterson/sluice/compare/v0.1.18...v0.1.19
[0.1.18]: https://github.com/preston-peterson/sluice/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/preston-peterson/sluice/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/preston-peterson/sluice/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/preston-peterson/sluice/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/preston-peterson/sluice/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/preston-peterson/sluice/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/preston-peterson/sluice/compare/v0.1.6...v0.1.12
[0.1.11]: https://github.com/preston-peterson/sluice/compare/v0.1.9...v0.1.11
[0.1.9]: https://github.com/preston-peterson/sluice/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/preston-peterson/sluice/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/preston-peterson/sluice/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/preston-peterson/sluice/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/preston-peterson/sluice/releases/tag/v0.1.5
