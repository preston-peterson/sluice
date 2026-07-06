//! Per-app byte accounting (#34) — the monitor side's per-app throughput.
//!
//! The `cgroup/connect` hook sees *who connects where* but not bytes transferred. So we read
//! **conntrack's per-flow byte counters** instead: a ~1Hz **dump** over ctnetlink
//! (`IPCTNL_MSG_CT_GET` + `NLM_F_DUMP`) pulls every flow's `CTA_COUNTERS_ORIG`/`_REPLY`, we diff
//! vs. the previous sample, and attribute each flow to an app by its **destination**
//! (`dst_ip:dst_port → app`) using a map the drain loop fills from connect events.
//!
//! **Approximate by design (v1):** flows to the *same host:port from different apps* attribute to
//! the most-recently-seen app. Accurate for the big consumers (a download, a stream, a game — one
//! app per host); exact per-flow attribution (source-port capture) is the "precise later" upgrade.
//!
//! Read-only (a dump changes nothing) — it cannot strand the box. IPv4 + TCP/UDP for v1, matching
//! the inbound observer. Idle-cheap: no dump happens unless a UI is subscribed.

use crate::dns::DnsCache;
use crate::inbound::{
    be16, find_attr, CTA_IP_V4_DST, CTA_IP_V4_SRC, CTA_PROTO_DST_PORT, CTA_PROTO_NUM,
    CTA_PROTO_SRC_PORT, CTA_TUPLE_IP, CTA_TUPLE_ORIG, CTA_TUPLE_PROTO, NETLINK_NETFILTER,
};
use sluice_proto::{AppRate, AppThroughput, HostRate};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::broadcast;

/// Per-app destinations reported in each snapshot. A browser proxies every tab's requests through
/// one process, so the destination — not the pid — is what tells you what the traffic actually is.
const MAX_HOSTS_PER_APP: usize = 8;

/// The destination → app map the drain loop maintains from connect events. Key is the *server*
/// side of an outbound connection (matches a conntrack flow's ORIG destination).
pub type DstAppMap = Arc<Mutex<HashMap<(Ipv4Addr, u16), AppId>>>;

/// The app a destination belongs to, captured (already enriched) at connect time.
#[derive(Clone)]
pub struct AppId {
    pub app: String, // process/comm name
    pub exe: String, // /proc/<pid>/exe
}

// ctnetlink dump request framing.
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
// Byte/packet counters (nested under CTA_COUNTERS_ORIG/_REPLY).
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_COUNTERS_BYTES: u16 = 2; // 64-bit, network byte order

/// A conntrack flow's stable identity across samples: (src ip, src port, dst ip, dst port, proto).
type FlowKey = (Ipv4Addr, u16, Ipv4Addr, u16, u8);

/// One outbound conntrack flow with its cumulative byte counters (this sample).
struct Flow {
    key: FlowKey,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    up_bytes: u64,   // ORIG direction: us → server
    down_bytes: u64, // REPLY direction: server → us
}

/// Per-app accumulation for one sample, including *where* the bytes went.
struct Agg {
    down: u64,
    up: u64,
    conns: u32,
    exe: String,
    hosts: HashMap<(Ipv4Addr, u16), (u64, u64)>, // dst → (down, up) this tick
}

/// Spawn the per-app accounting sampler on its own thread. Emits an [`AppThroughput`] snapshot
/// ~1Hz while at least one UI is subscribed; otherwise it stays idle (no dump).
pub fn spawn(dst_app: DstAppMap, dns: DnsCache, tx: broadcast::Sender<AppThroughput>) {
    thread::spawn(move || {
        ensure_acct();
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            eprintln!(
                "[sluice] per-app throughput disabled (netlink socket: {}); bandwidth-by-app won't show",
                std::io::Error::last_os_error()
            );
            return;
        }
        eprintln!(
            "[sluice] per-app throughput: conntrack byte accounting ready (idle until watched)"
        );
        run(fd, dst_app, dns, tx);
    });
}

fn run(fd: i32, dst_app: DstAppMap, dns: DnsCache, tx: broadcast::Sender<AppThroughput>) {
    let mut last: HashMap<FlowKey, (u64, u64)> = HashMap::new();
    let mut totals: HashMap<String, (u64, u64)> = HashMap::new(); // per-app cumulative (down, up)
    let mut last_t = Instant::now();
    let mut primed = false;
    let mut seq: u32 = 0;

    loop {
        thread::sleep(Duration::from_millis(1000));
        if tx.receiver_count() == 0 {
            // Nobody watching: drop state so we don't emit a stale spike when a UI reconnects.
            if primed {
                last.clear();
                totals.clear();
                primed = false;
            }
            continue;
        }
        seq = seq.wrapping_add(1);
        let flows = match dump(fd, seq) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("[sluice] conntrack dump failed ({e}); skipping this sample");
                continue;
            }
        };
        let now = Instant::now();

        // First sample after (re)subscribe: seed the baseline, emit nothing (avoids a startup spike).
        if !primed {
            last = flows
                .iter()
                .map(|f| (f.key, (f.down_bytes, f.up_bytes)))
                .collect();
            last_t = now;
            primed = true;
            continue;
        }

        let dt = now.duration_since(last_t).as_secs_f64().max(0.001);
        last_t = now;

        // Aggregate per-flow deltas per app, keeping each destination's share.
        let mut per_app: HashMap<String, Agg> = HashMap::new();
        let mut cur: HashMap<FlowKey, (u64, u64)> = HashMap::new();
        {
            let map = dst_app.lock().unwrap();
            for f in &flows {
                let (pd, pu) = last.get(&f.key).copied().unwrap_or((0, 0));
                // A replaced conntrack entry resets counters; if current < previous, count current.
                let ddown = if f.down_bytes >= pd {
                    f.down_bytes - pd
                } else {
                    f.down_bytes
                };
                let dup = if f.up_bytes >= pu {
                    f.up_bytes - pu
                } else {
                    f.up_bytes
                };
                cur.insert(f.key, (f.down_bytes, f.up_bytes));
                if ddown == 0 && dup == 0 {
                    continue;
                }
                if let Some(app) = map.get(&(f.dst_ip, f.dst_port)) {
                    let e = per_app.entry(app.app.clone()).or_insert_with(|| Agg {
                        down: 0,
                        up: 0,
                        conns: 0,
                        exe: app.exe.clone(),
                        hosts: HashMap::new(),
                    });
                    e.down += ddown;
                    e.up += dup;
                    e.conns += 1;
                    let h = e.hosts.entry((f.dst_ip, f.dst_port)).or_insert((0, 0));
                    h.0 += ddown;
                    h.1 += dup;
                }
            }
        }
        last = cur;

        let mut apps: Vec<AppRate> = per_app
            .into_iter()
            .map(|(app, agg)| {
                let t = totals.entry(app.clone()).or_insert((0, 0));
                t.0 += agg.down;
                t.1 += agg.up;
                // Where the bytes went — resolved via the DNS/SNI snoop, biggest first, capped.
                let mut hosts: Vec<HostRate> = agg
                    .hosts
                    .into_iter()
                    .map(|((ip, port), (d, u))| HostRate {
                        host: dns.get(IpAddr::V4(ip)).unwrap_or_else(|| ip.to_string()),
                        ip: ip.to_string(),
                        port: port as u32,
                        down_bytes_per_sec: (d as f64 / dt) as u64,
                        up_bytes_per_sec: (u as f64 / dt) as u64,
                    })
                    .collect();
                hosts.sort_by(|a, b| {
                    (b.down_bytes_per_sec + b.up_bytes_per_sec)
                        .cmp(&(a.down_bytes_per_sec + a.up_bytes_per_sec))
                });
                hosts.truncate(MAX_HOSTS_PER_APP);
                AppRate {
                    app,
                    exe: agg.exe,
                    down_bytes_per_sec: (agg.down as f64 / dt) as u64,
                    up_bytes_per_sec: (agg.up as f64 / dt) as u64,
                    down_bytes_total: t.0,
                    up_bytes_total: t.1,
                    conns: agg.conns,
                    hosts,
                }
            })
            .collect();
        apps.sort_by(|a, b| b.down_bytes_per_sec.cmp(&a.down_bytes_per_sec));
        let _ = tx.send(AppThroughput {
            apps,
            at_unix_ms: now_ms(),
        });
    }
}

/// Send the conntrack dump request and parse every flow's ORIG tuple + byte counters.
fn dump(fd: i32, seq: u32) -> std::io::Result<Vec<Flow>> {
    // nlmsghdr(16) + nfgenmsg(4).
    let mut req = [0u8; 20];
    req[0..4].copy_from_slice(&20u32.to_ne_bytes()); // nlmsg_len
    let ntype = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
    req[4..6].copy_from_slice(&ntype.to_ne_bytes()); // nlmsg_type
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes()); // nlmsg_flags
    req[8..12].copy_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
                                                    // nlmsg_pid = 0 (kernel assigns). nfgenmsg: family=AF_INET, version=0, res_id=0.
    req[16] = libc::AF_INET as u8;

    let sent = unsafe { libc::send(fd, req.as_ptr() as *const libc::c_void, req.len(), 0) };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut flows = Vec::new();
    let mut buf = [0u8; 65536];
    'outer: loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let mtype = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if len < 16 || off + len > n {
                break;
            }
            if mtype == NLMSG_DONE {
                break 'outer;
            }
            if mtype == NLMSG_ERROR {
                // A dump error: bail with whatever we have (errno is in the payload; treat as EIO).
                break 'outer;
            }
            let body = &buf[off + 16..off + len];
            if body.len() > 4 {
                if let Some(f) = parse_flow(&body[4..]) {
                    flows.push(f);
                }
            }
            off += (len + 3) & !3; // NLMSG_ALIGN
        }
    }
    Ok(flows)
}

/// Parse a conntrack entry's ORIG tuple + ORIG/REPLY byte counters into a [`Flow`] (IPv4 TCP/UDP).
fn parse_flow(attrs: &[u8]) -> Option<Flow> {
    let orig = find_attr(attrs, CTA_TUPLE_ORIG)?;
    let ip = find_attr(orig, CTA_TUPLE_IP)?;
    let proto = find_attr(orig, CTA_TUPLE_PROTO)?;

    let src = Ipv4Addr::from(<[u8; 4]>::try_from(find_attr(ip, CTA_IP_V4_SRC)?).ok()?);
    let dst = Ipv4Addr::from(<[u8; 4]>::try_from(find_attr(ip, CTA_IP_V4_DST)?).ok()?);
    let pnum = *find_attr(proto, CTA_PROTO_NUM)?.first()?;
    if pnum != 6 && pnum != 17 {
        return None; // TCP/UDP only
    }
    let sport = be16(find_attr(proto, CTA_PROTO_SRC_PORT)?)?;
    let dport = be16(find_attr(proto, CTA_PROTO_DST_PORT)?)?;

    // Counters are absent until the flow has traffic (and acct is on) — treat missing as 0.
    let up_bytes = counter_bytes(attrs, CTA_COUNTERS_ORIG);
    let down_bytes = counter_bytes(attrs, CTA_COUNTERS_REPLY);
    Some(Flow {
        key: (src, sport, dst, dport, pnum),
        dst_ip: dst,
        dst_port: dport,
        up_bytes,
        down_bytes,
    })
}

/// Read the 64-bit byte counter nested under a `CTA_COUNTERS_*` attribute (0 if absent).
fn counter_bytes(attrs: &[u8], which: u16) -> u64 {
    find_attr(attrs, which)
        .and_then(|nest| find_attr(nest, CTA_COUNTERS_BYTES))
        .and_then(|b| <[u8; 8]>::try_from(b.get(..8)?).ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

/// One-shot diagnostic (`sluice-engine ctacct-probe`): dump conntrack once and print the busiest
/// flows. Verifies the netlink dump + counter parsing against the live kernel (needs root; no app
/// attribution — that needs the running engine's connect events).
pub fn probe() {
    ensure_acct();
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
    if fd < 0 {
        eprintln!(
            "ctacct-probe: netlink socket failed: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    match dump(fd, 1) {
        Ok(mut flows) => {
            flows.sort_by(|a, b| (b.up_bytes + b.down_bytes).cmp(&(a.up_bytes + a.down_bytes)));
            println!(
                "conntrack: {} IPv4 TCP/UDP flows (top 20 by bytes)",
                flows.len()
            );
            println!(
                "  {:<21} {:>6}  {:>12} {:>12}",
                "dest", "proto", "up(orig)", "down(reply)"
            );
            for f in flows.iter().take(20) {
                let p = if f.key.4 == 6 { "tcp" } else { "udp" };
                println!(
                    "  {:<21} {:>6}  {:>12} {:>12}",
                    format!("{}:{}", f.dst_ip, f.dst_port),
                    p,
                    f.up_bytes,
                    f.down_bytes
                );
            }
        }
        Err(e) => eprintln!("ctacct-probe: dump failed: {e}"),
    }
}

/// Best-effort enable of per-flow byte counters; harmless if already on or unavailable.
fn ensure_acct() {
    let _ = std::fs::write("/proc/sys/net/netfilter/nf_conntrack_acct", "1\n");
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Build a minimal netlink attribute (aligned) with the given type + payload.
    fn attr(atype: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut v = Vec::new();
        v.extend_from_slice(&(len as u16).to_ne_bytes());
        v.extend_from_slice(&atype.to_ne_bytes());
        v.extend_from_slice(payload);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    // A full conntrack entry body: CTA_TUPLE_ORIG {ip{src,dst}, proto{num,sport,dport}} + counters.
    fn entry(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, up: u64, down: u64) -> Vec<u8> {
        let mut ipn = Vec::new();
        ipn.extend(attr(CTA_IP_V4_SRC, &src));
        ipn.extend(attr(CTA_IP_V4_DST, &dst));
        let mut pn = Vec::new();
        pn.extend(attr(CTA_PROTO_NUM, &[6]));
        pn.extend(attr(CTA_PROTO_SRC_PORT, &sport.to_be_bytes()));
        pn.extend(attr(CTA_PROTO_DST_PORT, &dport.to_be_bytes()));
        let mut tuple = Vec::new();
        tuple.extend(attr(CTA_TUPLE_IP, &ipn));
        tuple.extend(attr(CTA_TUPLE_PROTO, &pn));
        let mut body = Vec::new();
        body.extend(attr(CTA_TUPLE_ORIG, &tuple));
        body.extend(attr(
            CTA_COUNTERS_ORIG,
            &attr(CTA_COUNTERS_BYTES, &up.to_be_bytes()),
        ));
        body.extend(attr(
            CTA_COUNTERS_REPLY,
            &attr(CTA_COUNTERS_BYTES, &down.to_be_bytes()),
        ));
        body
    }

    #[test]
    fn parses_tuple_and_counters() {
        let body = entry(
            [192, 168, 1, 5],
            [93, 184, 216, 34],
            51000,
            443,
            1234,
            987654,
        );
        let f = parse_flow(&body).expect("parses");
        assert_eq!(f.dst_ip, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(f.dst_port, 443);
        assert_eq!(f.key.1, 51000); // src port
        assert_eq!(f.up_bytes, 1234); // ORIG = upload
        assert_eq!(f.down_bytes, 987654); // REPLY = download
    }

    #[test]
    fn missing_counters_are_zero_not_none() {
        // A tuple with no counters attr still parses (bytes = 0), rather than dropping the flow.
        let mut ipn = Vec::new();
        ipn.extend(attr(CTA_IP_V4_SRC, &[10, 0, 0, 1]));
        ipn.extend(attr(CTA_IP_V4_DST, &[1, 1, 1, 1]));
        let mut pn = Vec::new();
        pn.extend(attr(CTA_PROTO_NUM, &[17])); // UDP
        pn.extend(attr(CTA_PROTO_SRC_PORT, &40000u16.to_be_bytes()));
        pn.extend(attr(CTA_PROTO_DST_PORT, &53u16.to_be_bytes()));
        let mut tuple = Vec::new();
        tuple.extend(attr(CTA_TUPLE_IP, &ipn));
        tuple.extend(attr(CTA_TUPLE_PROTO, &pn));
        let body = attr(CTA_TUPLE_ORIG, &tuple);
        let f = parse_flow(&body).expect("parses without counters");
        assert_eq!(f.up_bytes, 0);
        assert_eq!(f.down_bytes, 0);
        assert_eq!(f.dst_port, 53);
    }

    #[test]
    fn icmp_flow_is_skipped() {
        let mut ipn = Vec::new();
        ipn.extend(attr(CTA_IP_V4_SRC, &[10, 0, 0, 1]));
        ipn.extend(attr(CTA_IP_V4_DST, &[1, 1, 1, 1]));
        let mut pn = Vec::new();
        pn.extend(attr(CTA_PROTO_NUM, &[1])); // ICMP — no ports, not accounted
        let mut tuple = Vec::new();
        tuple.extend(attr(CTA_TUPLE_IP, &ipn));
        tuple.extend(attr(CTA_TUPLE_PROTO, &pn));
        let body = attr(CTA_TUPLE_ORIG, &tuple);
        assert!(parse_flow(&body).is_none());
    }
}
