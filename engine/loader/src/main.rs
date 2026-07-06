//! sluice-engine (E3.1) — loader + control plane + event drainer + UI link.
//!
//! Loads `sluice-ebpf`, attaches `connect4`/`connect6` to the cgroup-v2 root, enforces a
//! persistent `BLOCKLIST` of deny rules in-kernel, async-drains the ring buffer, and serves the
//! Sluice UI over a gRPC stream on a hardened UDS — including **decision RPCs** so the UI can
//! add/remove rules (DEC-010 / E3.1). **Requires root** to load/attach BPF.
//!
//! Env:
//! - `SLUICE_RULES`: path to the JSON rule store (default `/var/lib/sluice/rules.json`). Loaded
//!   at startup and on SIGHUP; the decision RPCs rewrite it. (Replaces the old `IP:PORT` text.)
//! - `SLUICE_ENGINE_UDS`: socket to serve the UI on (default `/run/sluice/engine.sock`).
//! - `SLUICE_OWNER_UID`: uid allowed to connect (falls back to `SUDO_UID`); without it the UI
//!   link is disabled (the stdout drain still runs).
//!
//! Safety: default-allow — only listed rules are denied (no lockout risk). RPC-set rules pass an
//! engine-side safelist (never block loopback/DNS-stub/unspecified — the engine can't strand the
//! box even if the UI guard is bypassed); rules loaded directly from the (root-owned) file are
//! trusted as-is. The gRPC link is local-only (UDS), owner-uid only (chown 0600 + `SO_PEERCRED`).
//! All BPF programs auto-detach when this process exits (Ctrl-C).

use std::{
    collections::BTreeMap,
    fs::{File, Permissions},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    ptr,
    sync::{Arc, Mutex},
};

mod container;
mod ctacct;
mod dns;
mod inbound;
mod nflog;
mod nft;
mod sni;

use anyhow::Context as _;
use aya::{
    maps::{HashMap as BpfHashMap, MapData, RingBuf},
    programs::{CgroupAttachMode, CgroupSockAddr},
    Ebpf, Pod,
};
use serde::{Deserialize, Serialize};
use sluice_common::{rule_key4, rule_key6, ConnEvent, Key6, VERDICT_BLOCK};

/// Userspace wrapper over the shared [`Key6`] so it can be a BPF map key. `Key6` lives in the
/// no_std `common` crate (byte-identical to the kernel side), but `aya::Pod` can only be impl'd for
/// a local type — `#[repr(transparent)]` keeps the bytes identical.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct Key6Pod(Key6);
// SAFETY: Key6 is `#[repr(C)]` plain-old-data (u32s + u16 + zeroed padding), no pointers/padding
// surprises; safe to copy to/from the kernel map as raw bytes.
unsafe impl Pod for Key6Pod {}
use sluice_proto::{
    sluice_engine_server::{SluiceEngine, SluiceEngineServer},
    AppThroughput, ConnEvent as PbConnEvent, InboundAllow, InboundPolicy, InboundQuery,
    ListRequest, Rule as PbRule, RuleAck, RuleId, RuleList, WatchRequest,
};
use tokio::{
    io::unix::AsyncFd,
    net::UnixListener,
    signal::unix::{signal, SignalKind},
    sync::broadcast,
};
use tokio_stream::{
    wrappers::{BroadcastStream, UnixListenerStream},
    Stream, StreamExt,
};
use tonic::{transport::Server, Request, Response, Status};

const AF_INET6: u16 = 10;
const CGROUP2_ROOT: &str = "/sys/fs/cgroup";
const DEFAULT_UDS: &str = "/run/sluice/engine.sock";
const DEFAULT_RULES: &str = "/var/lib/sluice/rules.json";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // #27: standalone fail-closed lockdown control. Handled FIRST — it loads no BPF and starts no
    // gRPC server, because it's invoked precisely when the engine is (or should be) down: the
    // sluice-lockdown.service boot unit, the engine's ExecStopPost hook, and manual recovery all
    // call `sluice-engine lockdown <cmd>`.
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("lockdown") {
        return run_lockdown(argv.get(2).map(String::as_str).unwrap_or("status"), &argv);
    }
    if argv.get(1).map(String::as_str) == Some("ctacct-probe") {
        ctacct::probe(); // #34 diagnostic: verify conntrack byte accounting against the live kernel
        return Ok(());
    }

    // Where the compiled BPF object lives. Default points at the sibling ebpf build output;
    // override with SLUICE_BPF_OBJ.
    let obj = std::env::var("SLUICE_BPF_OBJ").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../ebpf/target/bpfel-unknown-none/release/sluice-ebpf"
        )
        .to_string()
    });
    eprintln!("[sluice] loading BPF object: {obj}");
    let mut bpf = Ebpf::load_file(&obj).with_context(|| format!("loading {obj}"))?;

    // Attach both connect hooks to the unified cgroup-v2 hierarchy root → covers every task.
    let cgroup = File::open(CGROUP2_ROOT).with_context(|| format!("opening {CGROUP2_ROOT}"))?;
    let mut attached = 0;
    for name in ["connect4", "connect6"] {
        // Warn-and-continue per program: one bad attach shouldn't kill the run or leak the
        // other program's (auto-detaching) link.
        match attach_one(&mut bpf, name, &cgroup) {
            Ok(()) => {
                eprintln!("[sluice] attached {name} -> {CGROUP2_ROOT}");
                attached += 1;
            }
            Err(e) => eprintln!("[sluice] WARN: {name} not attached: {e:#}"),
        }
    }
    if attached == 0 {
        anyhow::bail!("no connect hooks attached");
    }

    // Control plane: the BLOCKLIST map + the persistent rule store that drives it. Shared
    // (behind a Mutex) between the SIGHUP reload here and the decision RPCs in the gRPC server.
    let blocklist: BpfHashMap<_, u64, u8> = BpfHashMap::try_from(
        bpf.take_map("BLOCKLIST")
            .context("BLOCKLIST map not found")?,
    )?;
    let blocklist6: BpfHashMap<_, Key6Pod, u8> = BpfHashMap::try_from(
        bpf.take_map("BLOCKLIST6")
            .context("BLOCKLIST6 map not found")?,
    )?;
    let rules_path = std::env::var("SLUICE_RULES").unwrap_or_else(|_| DEFAULT_RULES.to_string());
    let rules = Arc::new(Mutex::new(RuleState::load(
        blocklist,
        blocklist6,
        PathBuf::from(&rules_path),
    )));

    // Inbound enforcement (E6.1): nftables input chain, off by default. Load the saved posture
    // and apply it (clearing any stale table from a prior crash first).
    let inbound_path = std::env::var("SLUICE_INBOUND")
        .unwrap_or_else(|_| "/var/lib/sluice/inbound.json".to_string());
    let inbound = Arc::new(Mutex::new(nft::Inbound::load(PathBuf::from(&inbound_path))));
    inbound.lock().unwrap().startup();
    // #27: the engine has now attached (eBPF outbound is live) and inbound is configured, so remove
    // any fail-closed table the boot unit or a prior crash's ExecStopPost installed — the engine has
    // taken over enforcement. No-op when lockdown was never armed.
    if let Err(e) = nft::lockdown_teardown() {
        eprintln!("[sluice] WARN: couldn't clear the fail-closed lockdown table: {e}");
    }

    // DNS snoop (E4): an IP→hostname cache populated from DNS responses, used to label events.
    let dns_cache = dns::DnsCache::default();
    // #E4.1: feed each DNS answer to the rule engine so name-rules keep their resolved IPs current in
    // the BLOCKLIST maps as they rotate. No-op on the snoop's hot path when there are no name-rules.
    let rules_for_dns = rules.clone();
    dns::spawn_snoop(dns_cache.clone(), move |answers| {
        if let Ok(mut r) = rules_for_dns.lock() {
            r.apply_name_matches(answers);
        }
    });

    // #E4.1b: a passive TLS-SNI snoop for names the DNS snoop can't see (DoH/DoT, hardcoded IPs). It
    // feeds (dst_ip, sni) into the SAME name-rule path AND labels the feed, so a blocked host is
    // caught by its ClientHello and DoH/hardcoded connections finally get a hostname.
    {
        let rules_for_sni = rules.clone();
        let cache_for_sni = dns_cache.clone();
        sni::spawn_snoop(inbound::local_ips(), move |obs| {
            for (ip, name) in obs {
                cache_for_sni.note(*ip, name.clone());
            }
            if let Ok(mut r) = rules_for_sni.lock() {
                r.apply_name_matches(obs);
            }
        });
    }

    // UI link: an event bus the gRPC server fans out to connected clients + the decision RPCs.
    let (events_tx, _) = broadcast::channel::<PbConnEvent>(1024);

    // #34 per-app throughput: a destination→app map the drain loop fills from connect events, and
    // a bus the conntrack accounting sampler fans out per-app byte rates on (idle until a UI subs).
    let dst_app: ctacct::DstAppMap = Arc::new(Mutex::new(std::collections::HashMap::new()));
    let (appbw_tx, _) = broadcast::channel::<AppThroughput>(16);
    ctacct::spawn(
        Arc::clone(&dst_app),
        dns_cache.clone(), // resolves each destination to a hostname for the per-app drill-down
        appbw_tx.clone(),
    );

    // Inbound observer (E6.0): surface incoming connections (remote → local) in the feed.
    // Observe-only — reads conntrack NEW events, changes nothing.
    {
        let tx = events_tx.clone();
        let dns = dns_cache.clone();
        inbound::spawn(inbound::local_ips(), move |ev| {
            if tx.receiver_count() == 0 {
                return;
            }
            let _ = tx.send(PbConnEvent {
                pid: 0,
                uid: 0,
                dst_ip: ev.peer.to_string(),
                dst_port: ev.local_port as u32,
                family: 2, // AF_INET
                verdict: 0,
                process_path: String::new(),
                comm: String::new(),
                at_unix_ms: now_ms(),
                dst_host: dns.get(IpAddr::V4(ev.peer)).unwrap_or_default(),
                process_args: Vec::new(),
                container: String::new(),
                inbound: true,
                protocol: proto_name(ev.proto).to_string(),
            });
        });
    }

    // Dropped-inbound observer (#23): NFLOG packets the enforce ruleset logs → BLOCKED inbound
    // rows. Idle in observe mode (no log rule then); conntrack NEW can't see drops, so this is the
    // only signal for inbound that enforcement rejected.
    {
        let tx = events_tx.clone();
        let dns = dns_cache.clone();
        nflog::spawn(move |ev| {
            if tx.receiver_count() == 0 {
                return;
            }
            let _ = tx.send(PbConnEvent {
                pid: 0,
                uid: 0,
                dst_ip: ev.peer.to_string(),
                dst_port: ev.local_port as u32,
                family: if ev.peer.is_ipv6() { 10 } else { 2 },
                verdict: VERDICT_BLOCK as u32,
                process_path: String::new(),
                comm: String::new(),
                at_unix_ms: now_ms(),
                dst_host: dns.get(ev.peer).unwrap_or_default(),
                process_args: Vec::new(),
                container: String::new(),
                inbound: true,
                protocol: proto_name(ev.proto).to_string(),
            });
        });
    }

    match owner_uid() {
        Some(uid) => {
            let uds =
                std::env::var("SLUICE_ENGINE_UDS").unwrap_or_else(|_| DEFAULT_UDS.to_string());
            let tx = events_tx.clone();
            let abw = appbw_tx.clone();
            let st = Arc::clone(&rules);
            let inb = Arc::clone(&inbound);
            let dc = dns_cache.clone();
            let path = PathBuf::from(&uds);
            tokio::spawn(async move {
                if let Err(e) = serve_engine_grpc(tx, abw, st, inb, dc, &path, uid).await {
                    eprintln!("[sluice] gRPC engine server stopped: {e:#}");
                }
            });
            eprintln!("[sluice] UI link: gRPC on {uds} (owner uid {uid})");
        }
        None => eprintln!("[sluice] no SLUICE_OWNER_UID/SUDO_UID — UI link disabled (stdout only)"),
    }

    let ring = RingBuf::try_from(
        bpf.take_map("EVENTS")
            .context("EVENTS ring buffer not found")?,
    )?;
    let mut async_ring = AsyncFd::new(ring)?;
    let mut sighup = signal(SignalKind::hangup()).context("install SIGHUP handler")?;
    // systemctl stop sends SIGTERM — handle it so we tear down the nftables table (reopen inbound).
    let mut sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;

    eprintln!("[sluice] draining connection events (Ctrl-C to stop, SIGHUP to reload rules)…");
    // Readiness marker (consumed by the .deb postinst update health-check / rollback — task #20):
    // its presence means connect4/connect6 attached (the eBPF verifier passed) and the control
    // plane is up. /run/sluice is recreated per start (RuntimeDirectory), so a stale marker from a
    // crashed start can't linger and false-positive the health check. Best-effort.
    let ready_path =
        std::env::var("SLUICE_READY").unwrap_or_else(|_| "/run/sluice/engine.ready".to_string());
    if let Err(e) = std::fs::write(&ready_path, b"ready\n") {
        eprintln!("[sluice] WARN: couldn't write readiness marker {ready_path}: {e}");
    }

    let mut count: u64 = 0;
    let mut blocked: u64 = 0;
    // Container attribution (cache id→name); only the drain touches it (single task).
    let mut containers = container::Containers::default();
    // Don't spam the journal with every allowed connection when run as a service — the events
    // go to the UI over gRPC anyway. Blocks are always logged (security audit); set
    // SLUICE_LOG_CONNS=1 to also log allows (debug).
    let log_conns = std::env::var("SLUICE_LOG_CONNS").is_ok();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\n[sluice] stopping (Ctrl-C); {count} events ({blocked} blocked).");
                break;
            }
            _ = sigterm.recv() => {
                eprintln!("[sluice] stopping (SIGTERM); {count} events ({blocked} blocked).");
                break;
            }
            _ = sighup.recv() => {
                eprintln!("[sluice] SIGHUP — reloading rules from {rules_path}");
                rules.lock().unwrap().reload();
            }
            guard = async_ring.readable_mut() => {
                let mut guard = guard?;
                let rb = guard.get_inner_mut();
                while let Some(item) = rb.next() {
                    if item.len() < ConnEvent::SIZE {
                        continue;
                    }
                    // The ring item is unaligned bytes; copy out a ConnEvent.
                    let ev: ConnEvent =
                        unsafe { ptr::read_unaligned(item.as_ptr() as *const ConnEvent) };
                    count += 1;
                    let is_block = ev.verdict == VERDICT_BLOCK;
                    if is_block {
                        blocked += 1;
                    }
                    if is_block || log_conns {
                        let tag = if is_block { "BLOCK" } else { "allow" };
                        println!("#{:<6} {:<5} pid={:<7} uid={:<6} -> {}", count, tag, ev.pid, ev.uid, fmt_dst(&ev));
                    }

                    // Fan out to the UI only when something is watching — skips the /proc
                    // enrichment cost entirely when no UI is attached. The #34 sampler needs the
                    // same attribution, so enrich when either the feed OR bandwidth is watched.
                    let watching_feed = events_tx.receiver_count() > 0;
                    let watching_bw = appbw_tx.receiver_count() > 0;
                    if watching_feed || watching_bw {
                        let (process_path, comm, process_args) = enrich(ev.pid);
                        // #34: remember this destination → app so the conntrack sampler can
                        // attribute a flow's bytes to the process that opened it (IPv4 v1).
                        if watching_bw && ev.family == libc::AF_INET as u16 {
                            let ip = std::net::Ipv4Addr::from(ev.daddr4.to_ne_bytes());
                            if let Ok(mut m) = dst_app.lock() {
                                m.insert(
                                    (ip, u16::from_be(ev.dport)),
                                    ctacct::AppId {
                                        app: comm.clone(),
                                        exe: process_path.clone(),
                                    },
                                );
                            }
                        }
                        if watching_feed {
                            let _ = events_tx.send(PbConnEvent {
                                pid: ev.pid,
                                uid: ev.uid,
                                dst_ip: fmt_ip(&ev),
                                dst_port: u16::from_be(ev.dport) as u32,
                                family: ev.family as u32,
                                verdict: ev.verdict as u32,
                                process_path,
                                comm,
                                at_unix_ms: now_ms(),
                                dst_host: dns_cache.get(ev_ip(&ev)).unwrap_or_default(),
                                process_args,
                                container: containers.label(ev.pid).unwrap_or_default(),
                                inbound: false,
                                protocol: proto_name(ev.protocol).to_string(),
                            });
                        }
                    }
                }
                guard.clear_ready();
            }
        }
    }

    // Reopen inbound on exit: remove our nftables table (no-op if it wasn't applied).
    if let Err(e) = nft::teardown() {
        eprintln!(
            "[sluice] WARN: nftables teardown failed (run `nft delete table inet sluice`): {e}"
        );
    } else {
        eprintln!("[sluice] inbound table removed; inbound reopened.");
    }
    Ok(())
}

/// #27 — the `sluice-engine lockdown <cmd>` subcommands. They act directly on nftables + the
/// on-disk posture with NO engine, NO BPF, NO gRPC — that's the whole point: lockdown is what runs
/// when the engine is down. Invoked by `sluice-lockdown.service` (boot), the engine's
/// `ExecStopPost` hook (stop/crash), and by an admin recovering a locked box.
fn run_lockdown(cmd: &str, argv: &[String]) -> anyhow::Result<()> {
    let path = PathBuf::from(
        std::env::var("SLUICE_INBOUND").unwrap_or_else(|_| "/var/lib/sluice/inbound.json".into()),
    );
    match cmd {
        // Boot unit + ExecStopPost: fail closed IF enabled, else ensure neither table lingers (open).
        "apply" => {
            let cfg = nft::read_config(&path);
            if cfg.lockdown {
                nft::apply_lockdown(&cfg)?;
                eprintln!(
                    "[sluice] lockdown ARMED — fail-closed nftables installed (engine down)."
                );
            } else {
                let _ = nft::lockdown_teardown();
                let _ = nft::teardown();
                eprintln!("[sluice] lockdown off — network open.");
            }
        }
        // Engine takeover on start; also the one-shot manual flush to un-strand a locked box.
        "clear" => {
            nft::lockdown_teardown()?;
            eprintln!("[sluice] fail-closed table removed; network open.");
        }
        "on" => {
            let cfg = nft::read_config(&path);
            let has_tcp = cfg
                .allow
                .iter()
                .any(|a| a.proto.eq_ignore_ascii_case("tcp"));
            let force = argv.iter().any(|a| a == "--force");
            if !has_tcp && !force {
                anyhow::bail!(
                    "refusing: lockdown with no TCP inbound allow-list drops ALL new inbound \
                     (including SSH) whenever the engine is down — on a remote box you'd need \
                     console access to recover. Add your port first (e.g. `sluice-rule inbound-set \
                     on tcp:22`), or pass --force for a deliberate full lockdown (fine at a physical \
                     desktop)."
                );
            }
            nft::persist_lockdown(&path, true)?;
            eprintln!(
                "[sluice] lockdown ENABLED — armed; it activates whenever the engine is down. \
                 Recover with `sudo sluice-engine lockdown off` or `sudo systemctl start sluice-engine`."
            );
        }
        "off" => {
            nft::persist_lockdown(&path, false)?;
            let _ = nft::lockdown_teardown();
            eprintln!("[sluice] lockdown DISABLED — fail-closed table removed; network open.");
        }
        "status" => {
            let cfg = nft::read_config(&path);
            println!(
                "lockdown enabled: {}",
                if cfg.lockdown { "yes" } else { "no" }
            );
            println!(
                "currently locked:  {}",
                if nft::lockdown_active() {
                    "YES — network is fail-closed right now"
                } else {
                    "no"
                }
            );
        }
        other => anyhow::bail!("unknown lockdown subcommand '{other}' (apply|clear|on|off|status)"),
    }
    Ok(())
}

// ----- BPF attach ----------------------------------------------------------------------

/// Load + attach one cgroup/connect program to the cgroup-v2 root.
///
/// Single (flags=0): the canonical cgroup *link* attach. The link API rejects the
/// ALLOW_MULTI/OVERRIDE flags with EINVAL (those are legacy prog_attach only). The engine
/// owns the root cgroup; coexisting with another firewall isn't needed (the E0 measurement
/// stops any conflicting firewall, and in production Sluice replaces it).
fn attach_one(bpf: &mut Ebpf, name: &str, cgroup: &File) -> anyhow::Result<()> {
    let prog: &mut CgroupSockAddr = bpf
        .program_mut(name)
        .with_context(|| format!("program {name} not found in object"))?
        .try_into()?;
    prog.load().with_context(|| format!("loading {name}"))?;
    prog.attach(cgroup, CgroupAttachMode::Single)
        .with_context(|| format!("attaching {name} to {CGROUP2_ROOT}"))?;
    Ok(())
}

// ----- rule store ----------------------------------------------------------------------

/// A persisted deny rule. Either an IP rule (`ip` set) or a name-rule (`host` set, #E4.1);
/// `port == 0` ⇒ any port. Backward compatible with the old `{ip, port}` files — `host` just
/// defaults to none, and a missing `ip` is fine for a name-rule.
#[derive(Serialize, Deserialize, Clone, Default)]
struct StoredRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default)]
    port: u16,
}

/// A name-rule at runtime (#E4.1): a host pattern whose current IPs are kept in the `BLOCKLIST` maps
/// by the DNS snoop. `derived` is the set of `(ip, port)` entries we've added for it, so removing the
/// rule cleans them up. Not persisted — re-learned from DNS (only `host` + `port` are stored).
struct NameRule {
    host: String,
    port: u16,
    derived: std::collections::HashSet<(IpAddr, u16)>,
}

/// Stable rule id, e.g. `v4:1.2.3.4:443` or `v6:[2606:4700::1]:443` (`:0` = any port). Opaque key —
/// the v6 brackets just keep it readable; it's looked up verbatim, never re-parsed.
fn rule_id(ip: &IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(_) => format!("v4:{ip}:{port}"),
        IpAddr::V6(_) => format!("v6:[{ip}]:{port}"),
    }
}

/// Stable id for a name-rule, e.g. `name:telemetry.example.com:443` (`:0` = any port).
fn name_id(host: &str, port: u16) -> String {
    format!(
        "name:{}:{port}",
        host.trim_end_matches('.').to_ascii_lowercase()
    )
}

/// Does a DNS name match a name-rule pattern? Exact, or a `*.suffix` wildcard that also matches the
/// apex (so `*.example.com` blocks `example.com` and `a.example.com`). Both sides normalised.
fn host_matches(pattern: &str, name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => name == suffix || name.ends_with(&format!(".{suffix}")),
        None => name == pattern,
    }
}

/// The BLOCKLIST map key for an (ipv4, port) rule — the same packing the kernel uses
/// (`sluice_common::rule_key4`): native-read of the network-order address + port.
fn map_key(ip: Ipv4Addr, port: u16) -> u64 {
    rule_key4(u32::from_ne_bytes(ip.octets()), port.to_be())
}

/// The BLOCKLIST6 map key for an (ipv6, port) rule — mirrors `map_key` for v6: each 4-byte octet
/// chunk read natively (matching the kernel's native read of `user_ip6[i]`) + the network-order
/// port. Wrapped as [`Key6Pod`] so it can be a BPF map key.
fn map_key6(ip: Ipv6Addr, port: u16) -> Key6Pod {
    let o = ip.octets();
    let addr = [
        u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
        u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
        u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
        u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
    ];
    Key6Pod(rule_key6(addr, port.to_be()))
}

/// Refuse rules (from the UI) that would strand the box. Root edits to the file bypass this.
/// Covers both families: `is_loopback` matches 127.0.0.0/8 and ::1; `is_unspecified` 0.0.0.0 and ::.
fn safelisted(ip: IpAddr) -> Option<&'static str> {
    if ip.is_loopback() {
        Some("refused: loopback (would strand local services and the DNS stub)")
    } else if ip.is_unspecified() {
        Some("refused: unspecified address (0.0.0.0 / ::)")
    } else {
        None
    }
}

/// The engine's rule state: the in-kernel BLOCKLIST maps (v4 + v6) + the on-disk JSON mirror.
struct RuleState {
    blocklist: BpfHashMap<MapData, u64, u8>,
    blocklist6: BpfHashMap<MapData, Key6Pod, u8>,
    items: BTreeMap<String, StoredRule>, // IP rules: id -> rule (sorted ⇒ stable list order)
    names: BTreeMap<String, NameRule>,   // #E4.1 name rules: id -> pattern + derived IPs
    path: PathBuf,
}

impl RuleState {
    /// Create from the maps and load any persisted rules into both the maps and `items`.
    fn load(
        blocklist: BpfHashMap<MapData, u64, u8>,
        blocklist6: BpfHashMap<MapData, Key6Pod, u8>,
        path: PathBuf,
    ) -> Self {
        let mut st = Self {
            blocklist,
            blocklist6,
            items: BTreeMap::new(),
            names: BTreeMap::new(),
            path,
        };
        st.load_from_file();
        st
    }

    /// Drop a rule's key from whichever kernel map owns its address family.
    fn map_remove(&mut self, ip: IpAddr, port: u16) {
        match ip {
            IpAddr::V4(v4) => {
                let _ = self.blocklist.remove(&map_key(v4, port));
            }
            IpAddr::V6(v6) => {
                let _ = self.blocklist6.remove(&map_key6(v6, port));
            }
        }
    }

    /// Read the JSON store and apply each rule to the map (no safelist — the file is
    /// root-trusted; no save — we just read it).
    fn load_from_file(&mut self) {
        let loaded: Vec<StoredRule> = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        for r in loaded {
            if let Some(host) = r.host {
                // #E4.1 name-rule: no IPs in the map yet — the DNS snoop fills them in as the host
                // resolves (and set_name seeds from the cache on creation).
                self.names.insert(
                    name_id(&host, r.port),
                    NameRule {
                        host,
                        port: r.port,
                        derived: Default::default(),
                    },
                );
            } else if let Some(ip_str) = r.ip.as_deref() {
                match ip_str.parse::<IpAddr>() {
                    Ok(ip) => self.insert_raw(ip, r.port),
                    Err(_) => eprintln!("[sluice] WARN: skipping bad rule ip {ip_str:?}"),
                }
            }
        }
        eprintln!(
            "[sluice] {} IP rule(s) + {} name rule(s) loaded from {}",
            self.items.len(),
            self.names.len(),
            self.path.display()
        );
    }

    /// Insert just the `(ip, port)` key into the right kernel map; returns whether it took. Shared by
    /// IP rules and name-rule derived IPs.
    fn insert_map(&mut self, ip: IpAddr, port: u16) -> bool {
        match ip {
            IpAddr::V4(v4) => self.blocklist.insert(map_key(v4, port), 1u8, 0).is_ok(),
            IpAddr::V6(v6) => self.blocklist6.insert(map_key6(v6, port), 1u8, 0).is_ok(),
        }
    }

    /// Insert into the right map + `items` (no safelist, no save). Shared by load and set.
    fn insert_raw(&mut self, ip: IpAddr, port: u16) {
        if self.insert_map(ip, port) {
            self.items.insert(
                rule_id(&ip, port),
                StoredRule {
                    ip: Some(ip.to_string()),
                    host: None,
                    port,
                },
            );
        } else {
            eprintln!("[sluice] WARN: map insert failed for {ip}:{port}");
        }
    }

    /// Write the JSON store (root-owned dir, `0600` file).
    fn save(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            let existed = dir.exists();
            std::fs::create_dir_all(dir)?;
            if !existed {
                std::fs::set_permissions(dir, Permissions::from_mode(0o755))?;
            }
        }
        // IP rules as-is, then name-rules as `{host, port}` (derived IPs are runtime-only).
        let mut list: Vec<StoredRule> = self.items.values().cloned().collect();
        list.extend(self.names.values().map(|nr| StoredRule {
            ip: None,
            host: Some(nr.host.clone()),
            port: nr.port,
        }));
        let json = serde_json::to_string_pretty(&list).unwrap_or_else(|_| "[]".into());
        std::fs::write(&self.path, json)?;
        std::fs::set_permissions(&self.path, Permissions::from_mode(0o600))?;
        Ok(())
    }

    /// Add a deny rule (RPC path): safelist-checked + persisted.
    fn set(&mut self, ip: IpAddr, port: u16) -> Result<(), String> {
        if let Some(reason) = safelisted(ip) {
            return Err(reason.to_string());
        }
        self.insert_raw(ip, port);
        self.save().map_err(|e| format!("persist failed: {e}"))?;
        Ok(())
    }

    /// Remove a rule by id (IP or #E4.1 name-rule); persist.
    fn remove(&mut self, id: &str) -> Result<(), String> {
        if let Some(nr) = self.names.remove(id) {
            // Drop every IP this name-rule derived into the maps.
            for (ip, port) in nr.derived {
                self.map_remove(ip, port);
            }
        } else if let Some(r) = self.items.remove(id) {
            if let Some(ip) = r.ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) {
                self.map_remove(ip, r.port);
            }
        } else {
            return Err("no such rule".to_string());
        }
        self.save().map_err(|e| format!("persist failed: {e}"))?;
        Ok(())
    }

    /// Add a name-rule (#E4.1): validate, store, and seed from the current DNS cache (`seed`) so
    /// already-known IPs for the host block immediately. The snoop keeps it current afterward.
    fn set_name(&mut self, host: &str, port: u16, seed: &[(IpAddr, String)]) -> Result<(), String> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host == "*" || host == "localhost" || host.ends_with(".localhost") {
            return Err("refused: empty, too-broad, or localhost host".to_string());
        }
        self.names
            .entry(name_id(&host, port))
            .or_insert_with(|| NameRule {
                host: host.clone(),
                port,
                derived: Default::default(),
            });
        self.save().map_err(|e| format!("persist failed: {e}"))?;
        self.apply_name_matches(seed); // seed-on-create
        Ok(())
    }

    /// Snoop hook (#E4.1): for each `(ip, name)` answer, add the IP to the maps for any name-rule the
    /// name matches (safelisted IPs skipped), tracking it so removal cleans up. No-op with no names.
    fn apply_name_matches(&mut self, answers: &[(IpAddr, String)]) {
        if self.names.is_empty() {
            return;
        }
        // Collect matches first — can't mutate the maps while borrowing `names`.
        let mut adds: Vec<(String, IpAddr, u16)> = Vec::new();
        for (ip, name) in answers {
            if safelisted(*ip).is_some() {
                continue;
            }
            for (id, nr) in &self.names {
                if host_matches(&nr.host, name) && !nr.derived.contains(&(*ip, nr.port)) {
                    adds.push((id.clone(), *ip, nr.port));
                }
            }
        }
        for (id, ip, port) in adds {
            if self.insert_map(ip, port) {
                if let Some(nr) = self.names.get_mut(&id) {
                    nr.derived.insert((ip, port));
                }
                eprintln!("[sluice]   + name-rule {id} → blocked {ip}:{port}");
            }
        }
    }

    /// Re-read the file from scratch (clear current map entries, then reload).
    fn reload(&mut self) {
        for r in std::mem::take(&mut self.items).into_values() {
            if let Some(ip) = r.ip.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) {
                self.map_remove(ip, r.port);
            }
        }
        for nr in std::mem::take(&mut self.names).into_values() {
            for (ip, port) in nr.derived {
                self.map_remove(ip, port);
            }
        }
        self.load_from_file();
    }

    /// All rules as proto messages (action 1 = block). IP rules carry `dst_ip`; #E4.1 name rules
    /// carry `dst_host` + a live `derived_ips` count of how many resolved IPs they're blocking.
    fn list(&self) -> Vec<PbRule> {
        let ip_rules = self.items.iter().map(|(id, r)| PbRule {
            id: id.clone(),
            action: 1,
            dst_ip: r.ip.clone().unwrap_or_default(),
            dst_host: String::new(),
            dst_port: r.port as u32,
            derived_ips: 0,
        });
        let name_rules = self.names.iter().map(|(id, nr)| PbRule {
            id: id.clone(),
            action: 1,
            dst_ip: String::new(),
            dst_host: nr.host.clone(),
            dst_port: nr.port as u32,
            derived_ips: nr.derived.len() as u32,
        });
        ip_rules.chain(name_rules).collect()
    }
}

// ----- UI gRPC link --------------------------------------------------------------------

/// uid permitted to connect to the engine socket: explicit `SLUICE_OWNER_UID`, else the
/// `SUDO_UID` we were launched under.
fn owner_uid() -> Option<u32> {
    std::env::var("SLUICE_OWNER_UID")
        .ok()
        .or_else(|| std::env::var("SUDO_UID").ok())
        .and_then(|s| s.parse().ok())
}

/// The engine's gRPC service: streams observed connections and serves the decision RPCs.
struct EngineSvc {
    tx: broadcast::Sender<PbConnEvent>,
    appbw_tx: broadcast::Sender<AppThroughput>, // #34 per-app throughput snapshots
    rules: Arc<Mutex<RuleState>>,
    inbound: Arc<Mutex<nft::Inbound>>,
    dns_cache: dns::DnsCache, // #E4.1: seed a new name-rule from already-resolved IPs
}

type EventStream = Pin<Box<dyn Stream<Item = Result<PbConnEvent, Status>> + Send>>;
type AppBwStream = Pin<Box<dyn Stream<Item = Result<AppThroughput, Status>> + Send>>;

#[tonic::async_trait]
impl SluiceEngine for EngineSvc {
    type WatchConnectionsStream = EventStream;
    type WatchAppThroughputStream = AppBwStream;

    async fn watch_connections(
        &self,
        _req: Request<WatchRequest>,
    ) -> Result<Response<EventStream>, Status> {
        eprintln!("[sluice] UI subscribed to connection stream");
        let rx = self.tx.subscribe();
        // Drop lagged markers (a slow UI just misses some rows; the feed is a live view).
        let stream = BroadcastStream::new(rx).filter_map(|r| r.ok().map(Ok));
        Ok(Response::new(Box::pin(stream)))
    }

    async fn watch_app_throughput(
        &self,
        _req: Request<WatchRequest>,
    ) -> Result<Response<AppBwStream>, Status> {
        eprintln!("[sluice] UI subscribed to per-app throughput");
        // Subscribing wakes the conntrack sampler (it stays idle with no receivers).
        let rx = self.appbw_tx.subscribe();
        let stream = BroadcastStream::new(rx).filter_map(|r| r.ok().map(Ok));
        Ok(Response::new(Box::pin(stream)))
    }

    async fn set_rule(&self, req: Request<PbRule>) -> Result<Response<RuleAck>, Status> {
        let r = req.into_inner();
        let port = r.dst_port as u16;

        // #E4.1: dst_host set ⇒ a name-rule (block by hostname; the DNS snoop keeps its IPs current).
        if !r.dst_host.trim().is_empty() {
            let seed = self.dns_cache.snapshot();
            let res = self
                .rules
                .lock()
                .unwrap()
                .set_name(&r.dst_host, port, &seed);
            return Ok(Response::new(match res {
                Ok(()) => {
                    eprintln!(
                        "[sluice]   + block name {}:{port} (via UI)",
                        r.dst_host.trim()
                    );
                    RuleAck {
                        ok: true,
                        error: String::new(),
                    }
                }
                Err(e) => {
                    eprintln!("[sluice]   ! name-rule refused {}: {e}", r.dst_host.trim());
                    RuleAck {
                        ok: false,
                        error: e,
                    }
                }
            }));
        }

        let ip = match r.dst_ip.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                return Ok(Response::new(RuleAck {
                    ok: false,
                    error: format!("bad IP: {}", r.dst_ip),
                }))
            }
        };
        let res = self.rules.lock().unwrap().set(ip, port);
        Ok(Response::new(match res {
            Ok(()) => {
                eprintln!("[sluice]   + block {ip}:{port} (via UI)");
                RuleAck {
                    ok: true,
                    error: String::new(),
                }
            }
            Err(e) => {
                eprintln!("[sluice]   ! rule refused {ip}:{port}: {e}");
                RuleAck {
                    ok: false,
                    error: e,
                }
            }
        }))
    }

    async fn remove_rule(&self, req: Request<RuleId>) -> Result<Response<RuleAck>, Status> {
        let id = req.into_inner().id;
        let res = self.rules.lock().unwrap().remove(&id);
        Ok(Response::new(match res {
            Ok(()) => {
                eprintln!("[sluice]   - rule {id} (via UI)");
                RuleAck {
                    ok: true,
                    error: String::new(),
                }
            }
            Err(e) => RuleAck {
                ok: false,
                error: e,
            },
        }))
    }

    async fn list_rules(&self, _req: Request<ListRequest>) -> Result<Response<RuleList>, Status> {
        let rules = self.rules.lock().unwrap().list();
        Ok(Response::new(RuleList { rules }))
    }

    async fn get_inbound_policy(
        &self,
        _req: Request<InboundQuery>,
    ) -> Result<Response<InboundPolicy>, Status> {
        let cfg = self.inbound.lock().unwrap().get();
        Ok(Response::new(InboundPolicy {
            enforce: cfg.enforce,
            public: cfg.public,
            lockdown: cfg.lockdown,
            allow: cfg
                .allow
                .into_iter()
                .map(|a| InboundAllow {
                    proto: a.proto,
                    port: a.port as u32,
                })
                .collect(),
        }))
    }

    async fn set_inbound_policy(
        &self,
        req: Request<InboundPolicy>,
    ) -> Result<Response<RuleAck>, Status> {
        let p = req.into_inner();
        let cfg = nft::InboundConfig {
            enforce: p.enforce,
            public: p.public,
            lockdown: p.lockdown,
            allow: p
                .allow
                .into_iter()
                .filter_map(|a| {
                    let port = u16::try_from(a.port).ok().filter(|p| *p != 0)?;
                    let proto = if a.proto.eq_ignore_ascii_case("udp") {
                        "udp"
                    } else {
                        "tcp"
                    };
                    Some(nft::AllowPort {
                        proto: proto.to_string(),
                        port,
                    })
                })
                .collect(),
        };
        let res = self.inbound.lock().unwrap().set(cfg);
        Ok(Response::new(match res {
            Ok(()) => {
                eprintln!("[sluice] inbound policy updated (via UI)");
                RuleAck {
                    ok: true,
                    error: String::new(),
                }
            }
            Err(e) => RuleAck {
                ok: false,
                error: e,
            },
        }))
    }
}

/// Serve the engine gRPC service on a hardened UDS. Root creates the socket; it is chowned to
/// the owner uid and set `0600` so the unprivileged UI (and only it) can connect, with a
/// `SO_PEERCRED` check as defence in depth. The parent dir is `0755` so the owner can traverse
/// to the socket. Local-only — no network egress (SEC-007).
#[allow(clippy::too_many_arguments)]
async fn serve_engine_grpc(
    tx: broadcast::Sender<PbConnEvent>,
    appbw_tx: broadcast::Sender<AppThroughput>,
    rules: Arc<Mutex<RuleState>>,
    inbound: Arc<Mutex<nft::Inbound>>,
    dns_cache: dns::DnsCache,
    path: &Path,
    owner_uid: u32,
) -> anyhow::Result<()> {
    let listener = bind_engine_uds(path, owner_uid)?;
    let incoming = UnixListenerStream::new(listener).filter_map(move |conn| match conn {
        Ok(stream) => match stream.peer_cred() {
            Ok(cred) if cred.uid() == owner_uid || cred.uid() == 0 => Some(Ok(stream)),
            Ok(cred) => {
                eprintln!(
                    "[sluice] rejected gRPC peer uid {} (not owner/root)",
                    cred.uid()
                );
                None
            }
            Err(e) => {
                eprintln!("[sluice] rejected gRPC peer: SO_PEERCRED failed: {e}");
                None
            }
        },
        Err(e) => Some(Err(e)),
    });

    Server::builder()
        .concurrency_limit_per_connection(64)
        .add_service(SluiceEngineServer::new(EngineSvc {
            tx,
            appbw_tx,
            rules,
            inbound,
            dns_cache,
        }))
        .serve_with_incoming(incoming)
        .await?;
    Ok(())
}

/// Bind the engine socket: `0755` dir (owner can traverse) + `0600` socket chowned to the
/// owner uid (only the owner can connect). Returns the listener.
fn bind_engine_uds(path: &Path, owner_uid: u32) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        // Only set perms on a dir we actually create — never chmod a pre-existing shared dir
        // (e.g. /tmp), which would clobber its sticky bit. Our default /run/sluice is ours.
        let existed = dir.exists();
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        if !existed {
            std::fs::set_permissions(dir, Permissions::from_mode(0o755))?;
        }
    }
    let _ = std::fs::remove_file(path); // clear any stale socket
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    // chown to the owner so the unprivileged UI can connect; leave gid unchanged (-1).
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let rc = unsafe { libc::chown(c_path.as_ptr(), owner_uid, u32::MAX) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("chown engine socket to owner");
    }
    Ok(listener)
}

// ----- formatting / enrichment ---------------------------------------------------------

/// Best-effort process attribution from `/proc` (root reads it reliably for any pid): the exe
/// path, `comm`, and the command-line args (which identify *which* node/python/etc. is connecting).
/// Empty when the process has already exited.
fn enrich(pid: u32) -> (String, String, Vec<String>) {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    // cmdline is NUL-separated (trailing NUL); split into args.
    let args = std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect()
        })
        .unwrap_or_default();
    (exe, comm, args)
}

/// The destination as an `IpAddr` (for the DNS-cache lookup).
fn ev_ip(ev: &ConnEvent) -> IpAddr {
    if ev.family == AF_INET6 {
        let mut bytes = [0u8; 16];
        for (i, word) in ev.daddr6.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        IpAddr::V4(Ipv4Addr::from(ev.daddr4.to_ne_bytes()))
    }
}

/// Render just the destination IP from an event's network-order address fields.
fn fmt_ip(ev: &ConnEvent) -> String {
    if ev.family == AF_INET6 {
        let mut bytes = [0u8; 16];
        for (i, word) in ev.daddr6.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        Ipv6Addr::from(bytes).to_string()
    } else {
        Ipv4Addr::from(ev.daddr4.to_ne_bytes()).to_string()
    }
}

/// Render the destination `ip:port` (IPv6 bracketed) for the stdout drain.
fn fmt_dst(ev: &ConnEvent) -> String {
    let port = u16::from_be(ev.dport);
    if ev.family == AF_INET6 {
        format!("[{}]:{}", fmt_ip(ev), port)
    } else {
        format!("{}:{}", fmt_ip(ev), port)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Render an `IPPROTO_*` number (#14) to the lowercase name the UI filters on. Empty for
/// unknown/0 so the UI can treat it as "other" rather than mislabel it.
fn proto_name(num: u8) -> &'static str {
    match num {
        6 => "tcp",
        17 => "udp",
        1 => "icmp",
        58 => "icmpv6",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::{host_matches, name_id};

    #[test]
    fn exact_host_matches_only_that_name() {
        assert!(host_matches(
            "telemetry.example.com",
            "telemetry.example.com"
        ));
        assert!(host_matches(
            "telemetry.example.com",
            "Telemetry.Example.COM."
        )); // case + trailing dot
        assert!(!host_matches("telemetry.example.com", "other.example.com"));
        assert!(!host_matches("example.com", "sub.example.com")); // exact ≠ subdomain
    }

    #[test]
    fn wildcard_matches_subdomains_and_apex() {
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(host_matches("*.example.com", "a.b.example.com"));
        assert!(host_matches("*.example.com", "example.com")); // apex too
        assert!(!host_matches("*.example.com", "example.org"));
        assert!(!host_matches("*.example.com", "notexample.com"));
        assert!(!host_matches("*.example.com", "evilexample.com")); // must be a label boundary
    }

    #[test]
    fn name_id_is_stable_and_normalised() {
        assert_eq!(
            name_id("Telemetry.Example.COM.", 443),
            "name:telemetry.example.com:443"
        );
        assert_eq!(name_id("host", 0), "name:host:0");
    }
}
