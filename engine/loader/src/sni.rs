//! Passive TLS-SNI snoop (E4.1b). The DNS snoop (dns.rs) can't see names resolved over DoH/DoT or
//! reached by a hardcoded IP — but the **SNI** in the TLS ClientHello is plaintext regardless. This
//! captures our own outbound ClientHellos, extracts `(dst_ip, sni)`, and feeds them to the SAME
//! callback the DNS snoop uses: name-rules block the IP (reactive — after the first observed
//! handshake), and the feed gets a hostname for otherwise-nameless (DoH/hardcoded) connections.
//!
//! Capture is `AF_PACKET` (root, read-only, no egress — SEC-007); we filter in userspace (TCP,
//! dst 443/853, ClientHello), like the DNS snoop. We only act on packets we SENT (src ∈ local IPs) so
//! a ClientHello arriving at a local TLS *server* can't be mistaken for our own outbound connection.

use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr},
};

// ETH_P_ALL, *not* ETH_P_IP: a protocol-specific packet socket only receives INBOUND packets — the
// kernel taps OUTGOING packets to ETH_P_ALL sockets only (dev_queue_xmit_nit). We need our own
// outbound ClientHellos, so we take the ETH_P_ALL firehose and filter in userspace (IPv4 + TCP:443/853).
const ETH_P_ALL: u16 = 0x0003;

/// Start the SNI snoop on a dedicated thread. `local_ips` distinguishes our outbound ClientHellos
/// from ones arriving at a local server. `on_observed` gets `(dst_ip, sni)` pairs (same shape as the
/// DNS snoop's answers) and must be quick + `Send`. Failure (e.g. no privilege) just disables it.
pub fn spawn_snoop<F>(local_ips: HashSet<IpAddr>, on_observed: F)
where
    F: Fn(&[(IpAddr, String)]) + Send + 'static,
{
    std::thread::spawn(move || {
        if let Err(e) = run(&local_ips, &on_observed) {
            eprintln!(
                "[sluice] SNI snoop disabled ({e}); DoH/hardcoded hosts won't be name-matched"
            );
        }
    });
}

fn run<F>(local_ips: &HashSet<IpAddr>, on_observed: &F) -> std::io::Result<()>
where
    F: Fn(&[(IpAddr, String)]),
{
    let proto = ETH_P_ALL.to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // We filter in userspace (TCP + dport 443/853 + ClientHello), like the DNS snoop — a verified
    // cBPF SO_ATTACH_FILTER to narrow delivery kernel-side is a future optimization, not risked here.
    eprintln!("[sluice] SNI snoop: capturing outbound TLS ClientHellos → name-match + feed labels");
    let mut buf = [0u8; 2048];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            continue;
        }
        if let Some((dst, sni)) = client_hello_sni(&buf[..n as usize], local_ips) {
            on_observed(&[(IpAddr::V4(dst), sni)]);
        }
    }
}

/// If `pkt` (an IPv4 datagram) is a TCP segment WE sent to :443/:853 carrying a TLS ClientHello,
/// return (server IP, SNI hostname). None otherwise.
fn client_hello_sni(pkt: &[u8], local_ips: &HashSet<IpAddr>) -> Option<(Ipv4Addr, String)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    if ihl < 20 || pkt[9] != 6 || pkt.len() < ihl + 20 {
        return None; // not TCP / truncated
    }
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if dport != 443 && dport != 853 {
        return None;
    }
    // Only our OWN outbound handshakes (src is a local address) — not a client hitting a local server.
    if !local_ips.contains(&IpAddr::V4(src)) {
        return None;
    }
    let data_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
    let payload_start = ihl + data_off;
    if payload_start >= pkt.len() {
        return None;
    }
    parse_sni(&pkt[payload_start..]).map(|sni| (dst, sni))
}

/// Extract the SNI host_name from a TLS handshake record's bytes (starting at the TLS record header).
/// Hand-rolled + bounds-checked (no deps), like the DNS parser. Only the first ClientHello record.
fn parse_sni(rec: &[u8]) -> Option<String> {
    // TLS record: content_type(0x16 handshake) | version(2) | length(2) | fragment...
    if rec.len() < 5 || rec[0] != 0x16 {
        return None;
    }
    // Take whatever handshake bytes are in THIS segment — a real ClientHello routinely exceeds one
    // TCP segment (MTU), so we must NOT require the full record length (rec[3..5]); the SNI is early
    // enough to be present. We don't reassemble segments, so a jumbo hello with a late SNI is missed.
    let hs = rec.get(5..)?;
    // Handshake: msg_type(0x01 ClientHello) | length(3) | body...
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let body = &hs[4..];
    // body: version(2) random(32) | session_id(1+n) | cipher_suites(2+n) | compression(1+n) | ext(2+n)
    let mut o = 2 + 32;
    let sid = *body.get(o)? as usize;
    o += 1 + sid;
    let cs = u16::from_be_bytes([*body.get(o)?, *body.get(o + 1)?]) as usize;
    o += 2 + cs;
    let comp = *body.get(o)? as usize;
    o += 1 + comp;
    let ext_total = u16::from_be_bytes([*body.get(o)?, *body.get(o + 1)?]) as usize;
    o += 2;
    let ext_end = (o + ext_total).min(body.len());
    // Walk extensions to find server_name (type 0x0000).
    while o + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[o], body[o + 1]]);
        let elen = u16::from_be_bytes([body[o + 2], body[o + 3]]) as usize;
        o += 4;
        if o + elen > ext_end {
            break;
        }
        if etype == 0x0000 {
            // server_name_list: list_len(2) | name_type(1, 0=host_name) | name_len(2) | host_name
            let e = &body[o..o + elen];
            if e.len() >= 5 && e[2] == 0 {
                let nlen = u16::from_be_bytes([e[3], e[4]]) as usize;
                let name = e.get(5..5 + nlen)?;
                let s = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
                return (!s.is_empty()).then_some(s);
            }
            return None;
        }
        o += elen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::parse_sni;

    // A minimal TLS record: handshake(0x16) v1.2, one ClientHello with a server_name extension.
    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let h = host.as_bytes();
        // server_name extension body: list_len | name_type(0) | name_len | host
        let mut sn = Vec::new();
        sn.extend_from_slice(&((h.len() + 3) as u16).to_be_bytes()); // server_name_list length
        sn.push(0); // host_name
        sn.extend_from_slice(&(h.len() as u16).to_be_bytes());
        sn.extend_from_slice(h);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type server_name
        ext.extend_from_slice(&(sn.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sn);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&0x0002u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // one cipher suite
        body.push(1); // compression len
        body.push(0); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01]; // ClientHello
        hs.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_from_a_client_hello() {
        let rec = client_hello_with_sni("Telemetry.Example.COM");
        assert_eq!(parse_sni(&rec).as_deref(), Some("telemetry.example.com"));
    }

    #[test]
    fn no_sni_returns_none() {
        // A ClientHello whose only bytes stop before extensions → no SNI.
        let mut rec = client_hello_with_sni("example.com");
        rec.truncate(10); // corrupt/short
        assert_eq!(parse_sni(&rec), None);
    }

    #[test]
    fn non_handshake_record_is_ignored() {
        assert_eq!(
            parse_sni(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]),
            None
        ); // app-data
        assert_eq!(parse_sni(&[]), None);
    }

    // Like client_hello_with_sni but with `pad` extra bytes (a padding extension) AFTER the SNI, and
    // the record/handshake lengths set to the FULL size — so truncating simulates a hello split
    // across TCP segments (we only capture the first). Regression for the real-world plen=1388 bug.
    fn client_hello_padded(host: &str, pad: usize) -> Vec<u8> {
        let h = host.as_bytes();
        let mut sn = Vec::new();
        sn.extend_from_slice(&((h.len() + 3) as u16).to_be_bytes());
        sn.push(0);
        sn.extend_from_slice(&(h.len() as u16).to_be_bytes());
        sn.extend_from_slice(h);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name FIRST
        ext.extend_from_slice(&(sn.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sn);
        ext.extend_from_slice(&0x0015u16.to_be_bytes()); // padding extension after it
        ext.extend_from_slice(&(pad as u16).to_be_bytes());
        ext.extend(std::iter::repeat(0u8).take(pad));

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&0x0002u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&[
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_when_the_record_is_truncated_across_segments() {
        let mut rec = client_hello_padded("blocked.example.net", 4000);
        assert!(rec.len() > 1400, "hello spans multiple segments");
        rec.truncate(600); // one TCP segment; SNI is in the first ~60 bytes
        assert_eq!(parse_sni(&rec).as_deref(), Some("blocked.example.net"));
    }
}
