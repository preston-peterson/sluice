//! Inbound enforcement via nftables (E6.1). The engine manages a dedicated `inet sluice` table
//! with a default-deny `input` chain; `established,related` + loopback are always accepted
//! (structural — dropping those would kill replies to your own outbound), then the user's
//! allow-list, then drop. Off by default (observe); the UI toggles it.
//!
//! Programs nftables by piping an atomic ruleset to `nft -f -` (root). The table is removed on
//! stop/exit and on startup (clearing any stale table from a crash), so stopping the engine
//! reopens inbound — recovery is `sudo systemctl stop sluice-engine` (or `nft delete table inet
//! sluice`). NOTE: this filters the host's own INPUT; Docker-published ports traverse FORWARD,
//! not INPUT, so they aren't affected (a later concern).

use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde::{Deserialize, Serialize};

/// An allowed inbound port.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct AllowPort {
    pub proto: String, // "tcp" | "udp"
    pub port: u16,
}

/// Persisted inbound posture.
#[derive(Serialize, Deserialize, Clone, Default)]
pub struct InboundConfig {
    #[serde(default)]
    pub enforce: bool,
    #[serde(default)]
    pub allow: Vec<AllowPort>,
    /// Public-network mode (#38): lock down inbound for untrusted networks — enforce default-deny
    /// with the allow-list SUSPENDED (not modified), so switching it off restores the exact prior
    /// posture. Implies enforcement regardless of `enforce`.
    #[serde(default)]
    pub public: bool,
    /// Fail-closed lockdown (#27): opt-in, off by default. When true, a persistent
    /// `inet sluice_lockdown` table (input + output `policy drop`) takes over whenever the engine
    /// ISN'T running — a crash, an explicit stop, or the pre-attach window at boot — so the network
    /// fails CLOSED instead of going wide open. It deliberately inverts the normal "engine-down =
    /// open" default; the engine removes the table once it has attached. Only loopback,
    /// established/related, ICMPv6 ND, and the inbound allow-list survive.
    #[serde(default)]
    pub lockdown: bool,
}

impl InboundConfig {
    /// Whether the nftables table should be installed (public mode forces enforcement on).
    pub fn active(&self) -> bool {
        self.enforce || self.public
    }
}

/// Owns the inbound config + its on-disk mirror, and drives the nftables table.
pub struct Inbound {
    cfg: InboundConfig,
    path: PathBuf,
}

impl Inbound {
    pub fn load(path: PathBuf) -> Self {
        let cfg = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self { cfg, path }
    }

    pub fn get(&self) -> InboundConfig {
        self.cfg.clone()
    }

    /// On startup: clear any stale table, then enforce if the saved posture says so.
    pub fn startup(&self) {
        let _ = teardown();
        if self.cfg.active() {
            match apply(&self.cfg) {
                Ok(()) => eprintln!("[sluice] inbound {}", posture_line(&self.cfg)),
                Err(e) => eprintln!("[sluice] WARN: inbound enforce failed: {e}"),
            }
        } else {
            eprintln!("[sluice] inbound observe (enforcement off)");
        }
    }

    /// Replace the posture: persist + apply (or tear down).
    pub fn set(&mut self, cfg: InboundConfig) -> Result<(), String> {
        // Apply first so a bad ruleset doesn't get persisted as the active posture.
        if cfg.active() {
            apply(&cfg).map_err(|e| e.to_string())?;
        } else {
            teardown().map_err(|e| e.to_string())?;
        }
        self.cfg = cfg;
        self.save().map_err(|e| e.to_string())?;
        eprintln!("[sluice] inbound {}", posture_line(&self.cfg));
        Ok(())
    }

    fn save(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let json = serde_json::to_string_pretty(&self.cfg).unwrap_or_else(|_| "{}".into());
        std::fs::write(&self.path, json)?;
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
}

/// One-line posture description for the journal.
fn posture_line(cfg: &InboundConfig) -> String {
    if cfg.public {
        format!(
            "PUBLIC-NETWORK lockdown (allow-list suspended: {} rule(s) held)",
            cfg.allow.len()
        )
    } else if cfg.enforce {
        format!(
            "ENFORCING (default-deny + {} allow rule(s))",
            cfg.allow.len()
        )
    } else {
        "observe (enforcement off)".to_string()
    }
}

/// Remove the engine's nftables table — call on exit so inbound reopens.
pub fn teardown() -> std::io::Result<()> {
    // "add then delete" so it never errors whether or not the table currently exists.
    nft("add table inet sluice\ndelete table inet sluice\n")
}

/// Apply the default-deny input chain with the config's allow-list (atomic replace). In
/// public-network mode (#38) the allow-list is suspended: no user port is opened.
fn apply(cfg: &InboundConfig) -> std::io::Result<()> {
    nft(&ruleset(cfg))
}

/// Build the full nftables ruleset for a posture (separated from apply() for testability).
fn ruleset(cfg: &InboundConfig) -> String {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    if !cfg.public {
        for a in &cfg.allow {
            if a.proto.eq_ignore_ascii_case("udp") {
                udp.push(a.port)
            } else {
                tcp.push(a.port)
            }
        }
    }
    let ports = |v: &[u16]| {
        v.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut rules = String::new();
    rules.push_str("    ct state established,related accept\n");
    rules.push_str("    iif \"lo\" accept\n");
    rules.push_str("    ct state invalid drop\n");
    // Essential ICMPv6 neighbor discovery — without these a default-deny input breaks IPv6
    // entirely (no NDP = no v6 neighbor resolution, no SLAAC). Structural, like established/
    // related; kept in public-network mode too.
    rules.push_str(
        "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n",
    );
    if !tcp.is_empty() {
        rules.push_str(&format!("    tcp dport {{ {} }} accept\n", ports(&tcp)));
    }
    if !udp.is_empty() {
        rules.push_str(&format!("    udp dport {{ {} }} accept\n", ports(&udp)));
    }
    // Silently drop broadcast/multicast (mDNS, SSDP, DLNA/Plex discovery, DHCP chatter): it floods
    // the blocked-inbound feed with benign LAN discovery noise and buries the unicast knocks that
    // actually matter (a port scan, an SSH probe). Placed AFTER the allow-list (an explicit allow
    // still wins) and BEFORE the log rule, so it's dropped without logging. #38. It was already
    // being dropped by policy — this just stops it being logged as a "blocked" event.
    rules.push_str("    meta pkttype { broadcast, multicast } drop\n");
    // Log packets about to be dropped to NFLOG so the UI can show BLOCKED inbound (#23). `log` is
    // non-terminating and only accepted packets leave the chain above, so exactly the to-be-dropped
    // packets are logged, then the chain's `policy drop` drops them (unchanged).
    rules.push_str(&format!(
        "    counter log group {}\n",
        crate::nflog::NFLOG_GROUP
    ));

    // Atomic replace: add (ensures exists) → delete → add fresh, all in one `nft -f` transaction.
    format!(
        "add table inet sluice\n\
         delete table inet sluice\n\
         add table inet sluice {{\n\
         \x20 chain input {{\n\
         \x20   type filter hook input priority 0; policy drop;\n\
         {rules}\
         \x20 }}\n\
         }}\n"
    )
}

// ----- Fail-closed lockdown (#27) --------------------------------------------------------------
//
// A SEPARATE `inet sluice_lockdown` table with input AND output `policy drop`, installed only when
// the engine is NOT running (boot pre-attach, crash, or explicit stop) so the network fails CLOSED.
// Outbound must be nftables here because the eBPF cgroup/connect program is gone with the engine.
// The engine removes this table once it has attached (it enforces via eBPF + `inet sluice` then).

/// The lockdown table name (distinct from the live `inet sluice`).
const LOCKDOWN_TABLE: &str = "sluice_lockdown";

/// Read the persisted inbound posture straight off disk — used by the standalone `lockdown`
/// subcommands, which run precisely because the engine (and its in-memory config) isn't up.
pub fn read_config(path: &Path) -> InboundConfig {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Flip the persisted `lockdown` flag directly on disk (for `sluice-engine lockdown on|off`, which
/// must work with no engine running). Preserves the rest of the posture; writes `0600`.
pub fn persist_lockdown(path: &Path, on: bool) -> std::io::Result<InboundConfig> {
    let mut cfg = read_config(path);
    cfg.lockdown = on;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".into());
    std::fs::write(path, json)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(cfg)
}

/// Install the fail-closed table (boot unit + engine `ExecStopPost` when lockdown is enabled). The
/// live `inet sluice` table is removed first — the lockdown table takes over inbound while down.
pub fn apply_lockdown(cfg: &InboundConfig) -> std::io::Result<()> {
    let _ = teardown();
    nft(&lockdown_ruleset(cfg))
}

/// Remove the fail-closed table — the engine's takeover on start, and the manual recovery path.
pub fn lockdown_teardown() -> std::io::Result<()> {
    nft(&format!(
        "add table inet {LOCKDOWN_TABLE}\ndelete table inet {LOCKDOWN_TABLE}\n"
    ))
}

/// Is the fail-closed table currently loaded (i.e. is the network locked down right now)?
pub fn lockdown_active() -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", LOCKDOWN_TABLE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Build the fail-closed ruleset: input + output default-drop, keeping only what's structural
/// (loopback, established/related, ICMPv6 ND) plus the inbound allow-list (so SSH stays reachable
/// for recovery). Outbound otherwise closed. Separated from apply for testability.
fn lockdown_ruleset(cfg: &InboundConfig) -> String {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for a in &cfg.allow {
        if a.proto.eq_ignore_ascii_case("udp") {
            udp.push(a.port)
        } else {
            tcp.push(a.port)
        }
    }
    let ports = |v: &[u16]| {
        v.iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };

    // INPUT: mirror the live enforce chain's structural allows + the allow-list, then drop.
    let mut input = String::new();
    input.push_str("      ct state established,related accept\n");
    input.push_str("      iif \"lo\" accept\n");
    input.push_str("      ct state invalid drop\n");
    input.push_str(
        "      icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept\n",
    );
    if !tcp.is_empty() {
        input.push_str(&format!("      tcp dport {{ {} }} accept\n", ports(&tcp)));
    }
    if !udp.is_empty() {
        input.push_str(&format!("      udp dport {{ {} }} accept\n", ports(&udp)));
    }
    input.push_str("      meta pkttype { broadcast, multicast } drop\n");

    // OUTPUT: only loopback + replies to accepted connections + the ICMPv6 ND we originate. Every
    // NEW outbound is dropped — this is the fail-closed half the eBPF program can't cover when down.
    let mut output = String::new();
    output.push_str("      ct state established,related accept\n");
    output.push_str("      oif \"lo\" accept\n");
    output.push_str(
        "      icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n",
    );

    format!(
        "add table inet {LOCKDOWN_TABLE}\n\
         delete table inet {LOCKDOWN_TABLE}\n\
         add table inet {LOCKDOWN_TABLE} {{\n\
         \x20 chain input {{\n\
         \x20   type filter hook input priority 0; policy drop;\n\
         {input}\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority 0; policy drop;\n\
         {output}\
         \x20 }}\n\
         }}\n"
    )
}

/// Pipe a ruleset to `nft -f -`.
fn nft(ruleset: &str) -> std::io::Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("nft stdin")
        .write_all(ruleset.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(enforce: bool, public: bool) -> InboundConfig {
        InboundConfig {
            enforce,
            public,
            lockdown: false,
            allow: vec![
                AllowPort {
                    proto: "tcp".into(),
                    port: 22,
                },
                AllowPort {
                    proto: "udp".into(),
                    port: 5353,
                },
            ],
        }
    }

    #[test]
    fn enforce_opens_the_allow_list() {
        let r = ruleset(&cfg(true, false));
        assert!(r.contains("tcp dport { 22 } accept"));
        assert!(r.contains("udp dport { 5353 } accept"));
        assert!(r.contains("policy drop"));
    }

    #[test]
    fn public_mode_suspends_the_allow_list() {
        let r = ruleset(&cfg(true, true));
        assert!(!r.contains("dport"), "no user port may be open: {r}");
        assert!(r.contains("ct state established,related accept"));
        assert!(r.contains("iif \"lo\" accept"));
        assert!(r.contains("policy drop"));
    }

    #[test]
    fn icmpv6_neighbor_discovery_always_survives() {
        for c in [cfg(true, false), cfg(true, true)] {
            let r = ruleset(&c);
            assert!(r.contains("nd-neighbor-solicit"), "v6 ND must be accepted");
        }
    }

    #[test]
    fn broadcast_multicast_dropped_silently_after_nd_before_log() {
        for c in [cfg(true, false), cfg(true, true)] {
            let r = ruleset(&c);
            let drop = r
                .find("meta pkttype { broadcast, multicast } drop")
                .expect("multicast drop present");
            let nd = r.find("nd-neighbor-solicit").expect("nd accept");
            let log = r.find("log group").expect("log rule");
            // ND (some ND is multicast) must be accepted BEFORE the multicast drop, and the drop
            // must come BEFORE the log rule so the noise is dropped without being logged.
            assert!(nd < drop, "ND must precede the multicast drop");
            assert!(drop < log, "multicast drop must precede the log rule");
        }
    }

    #[test]
    fn lockdown_drops_both_directions_but_keeps_recovery_paths() {
        let r = lockdown_ruleset(&cfg(false, false));
        // Two chains, both fail closed.
        assert!(r.contains("chain input"), "has an input chain");
        assert!(r.contains("chain output"), "has an output chain");
        assert_eq!(
            r.matches("policy drop").count(),
            2,
            "input AND output default-drop"
        );
        // Separate table from the live one.
        assert!(r.contains("table inet sluice_lockdown"));
        // Recovery paths survive: loopback both ways, established, and the inbound allow-list (SSH).
        assert!(r.contains("iif \"lo\" accept"), "inbound loopback");
        assert!(r.contains("oif \"lo\" accept"), "outbound loopback");
        assert_eq!(
            r.matches("ct state established,related accept").count(),
            2,
            "established accepted in both directions (so replies + the SSH session survive)"
        );
        assert!(
            r.contains("tcp dport { 22 } accept"),
            "SSH stays reachable for recovery"
        );
    }

    #[test]
    fn lockdown_output_has_no_general_egress() {
        // The only outbound allowances are structural: loopback, established, ICMPv6 ND. No new
        // egress (no DNS, no dport allows on output) — that's the fail-closed guarantee.
        let out = lockdown_ruleset(&cfg(false, false));
        let out_chain = &out[out.find("chain output").unwrap()..];
        assert!(
            !out_chain.contains("dport"),
            "no destination-port egress in the output chain: {out_chain}"
        );
    }

    #[test]
    fn public_implies_active_and_preserves_the_list() {
        let c = cfg(false, true); // observe + public -> still installs the table
        assert!(c.active());
        assert_eq!(c.allow.len(), 2, "allow-list is suspended, not modified");
    }
}
