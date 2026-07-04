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
    path::PathBuf,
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
    fn public_implies_active_and_preserves_the_list() {
        let c = cfg(false, true); // observe + public -> still installs the table
        assert!(c.active());
        assert_eq!(c.allow.len(), 2, "allow-list is suspended, not modified");
    }
}
