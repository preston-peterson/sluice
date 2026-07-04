# Sluice

A polished, modern **application firewall and network monitor** for Ubuntu (GNOME).
Sluice watches and controls **both outbound and inbound** connections on your machine, with a
live decision feed and a two-click allow/block workflow.

Why it exists: on a typical desktop it's *hard to see what's connecting out* and *hard to find
and allow the traffic you actually want*. Sluice puts that front-and-center.

![The Sluice desktop app: a live connection feed with two-click allow/block, verdict count chips, the
left-rail views, and the firewall-rules panel](docs/images/desktop.png)

## Architecture

Sluice is two parts with a clean privilege split:

```
┌─ sluice-ui (unprivileged, your user) ─┐        ┌─ sluice-engine (root systemd service) ─┐
│  Tauri desktop app · live feed ·      │ gRPC   │  eBPF cgroup/connect (outbound) ·       │
│  allow/block · history (SQLite)       │◄──────►│  nftables + conntrack (inbound) ·       │
│  gRPC CLIENT                          │  UDS   │  passive DNS snoop · gRPC SERVER        │
└───────────────────────────────────────┘        └────────────────────────────────────────┘
                                                   enforces in-kernel; streams events to the UI
```

- **Engine** (`engine/`): a small **root daemon** that does the actual enforcement — an
  `cgroup/connect` eBPF program denies outbound connections from an in-kernel rule map (~1µs per
  connection), an `nftables` table gates inbound, and a passive DNS snoop + `/proc`/container
  enrichment label the events. It serves the UI over a hardened Unix socket (`0600`,
  `SO_PEERCRED`-gated to the owner).
- **UI** (`crates/sluice-ui`): an **unprivileged Tauri app** — a gRPC *client* of the engine. It
  renders the feed, writes rules (the root engine does the privileged work), and keeps local
  history. It never runs as root and makes no network calls of its own.
- **TUI** (`crates/sluice-tui`): a **headless terminal client** for servers over SSH — the same
  gRPC client, no desktop and no WebKit. It ships in a lean `sluice-server` package (engine + TUI +
  CLI only). Enforcement always lives in the engine; the frontends just observe and edit rules.

## What it does

- **Feed** — coalesced live activity with free-text + verdict + protocol/category filters, a
  **time-window** view (live / hour / today / 7d), expandable per-row detail (pid/uid, src/dst,
  protocol, destination country via offline geoIP, on-demand rDNS), a **process explainer**
  (local-only), and **project grouping** by launching app.
- **Act** — **two-click allow/block** with a scope × duration picker, confirmation, and a
  critical-host safelist; a firewall-rules panel; outbound rules enforced in-kernel for **IPv4 and
  IPv6**. **Mark apps reviewed** to quiet known-good traffic (drops the NEW badge + new-app alerts).
- **Views** — **Apps** and **Destinations** permission panels (with real rule posture), **Usage**
  top-talkers, a **Security** event log, and **Inbound** control (observe ↔ enforce + an
  allow-list, with per-port drill-down) — including a one-click **public-network lockdown** that
  drops all unsolicited inbound for untrusted wifi (hotel/café/airport), restored with one click.
- **Integration** — system tray, desktop notifications, engine-status indicator, a live bandwidth
  graph (optional GNOME top-bar indicator), and **persisted history** (SQLite) so the feed survives
  restarts.
- **Headless** — a **terminal UI** (`sluice-tui`) and a lean **`sluice-server` package** (engine +
  TUI + CLI, no desktop, no WebKit) drive the same engine over SSH: live feed, block/unblock, the
  public-network toggle, filter, and a `--plain` pipe mode.

The headless terminal client (`sluice-tui`) — the same engine, no desktop, over SSH:

![The Sluice headless TUI: a live feed pane and a rules pane, with block/unblock, a public-network
lockdown toggle, filtering, and inbound-enforcement status](docs/images/tui.png)
- **Safe by default** — the default posture is monitor (never holds traffic); the engine is
  default-allow + denylist, so there's no lockout risk. Recovery is always
  `sudo systemctl stop sluice-engine`.

## Repo layout

| Path | What |
|---|---|
| `crates/sluice-ui` | The Tauri desktop app (unprivileged gRPC client) — the feed + allow/block UI. |
| `crates/sluice-tui` | The headless terminal client (`ratatui`) — same engine, no desktop/WebKit. |
| `crates/sluice-types` | UI-agnostic value types (feed/verdict/decision) shared by the UI. |
| `crates/sluice-proto` | The engine↔UI gRPC contract (`sluice.proto`) + generated stubs. |
| `engine/loader` | The root engine daemon: loads/attaches the eBPF, rule store, inbound nftables, gRPC server. |
| `engine/ebpf` | The `cgroup/connect{4,6}` eBPF program (built on nightly + `bpf-linker`). |
| `engine/common` | The shared eBPF↔loader ABI. |
| `scripts/`, `justfile` | Dev bootstrap + common tasks. |

## Install

**Recommended — prebuilt package.** Download the `.deb` from the latest release and install it;
**no build toolchain required**:

```bash
sudo apt install ./Sluice-Firewall_<version>_amd64.deb
```

It's a single combined package (named `sluice-firewall`) with both halves — the desktop UI and the
prebuilt root engine + its systemd unit. `apt` pulls the runtime libraries automatically, and the package's
install scripts enable and start the `sluice-engine` service and record the authorized owner UID in
`/etc/sluice/engine.env`.

**From source.** From a checkout, one command builds both halves and installs the same combined
package, pulling in the build toolchain as needed:

```bash
./install.sh
```

Then launch **Sluice** from your app menu (or run `sluice-ui`). The engine runs as a root systemd
service (`sluice-engine`); the UI is per-user and unprivileged. Recovery is always
`sudo systemctl stop sluice-engine`. To update, install a newer release `.deb` (or
`git pull && ./install.sh`); to remove everything, `./uninstall.sh` (or `sudo apt remove sluice-firewall`).

**Headless servers.** For a machine with no desktop, install the lean **`sluice-server`** package
instead — engine + terminal UI (`sluice-tui`) + CLI (`sluice-rule`), with **no WebKit/GUI
dependency**. It ships as the `sluice-server_*.deb` asset on the
[latest release](https://github.com/preston-peterson/sluice/releases/latest) (right alongside the
desktop package): `sudo apt install ./sluice-server_*.deb`, then drive it over SSH with `sluice-tui`.
The two packages conflict — install one *or* the other.

See [`docs/INSTALL.md`](docs/INSTALL.md) for details and options.

## Development

```bash
just setup          # Rust toolchain + protoc + Tauri/WebKitGTK libs
just check          # fmt + clippy + tests
just engine-build   # build the eBPF object + the root loader (needs nightly + bpf-linker)
just ui             # run the desktop app against a running engine
just tui            # run the headless terminal client against a running engine
just package-server # build the lean server .deb (engine + TUI + CLI, no WebKit)
```

## License

Sluice is free software under the **GNU General Public License v3.0 or later**
(`GPL-3.0-or-later`) — see [`LICENSE`](LICENSE). Copyright © 2026 Preston Peterson.
