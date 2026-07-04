//! sluice-rule — a tiny gRPC client for the engine's decision RPCs (E3.1 diagnostic / test).
//!
//! Run as the owner (or root) while `sluice-engine` is up:
//!   sluice-rule list
//!   sluice-rule block <ip> [port]     # port omitted / 0 = any port to that IP
//!   sluice-rule block-host <host> [port]   # #E4.1 block by name (exact or *.suffix); DNS-tracked
//!   sluice-rule remove <id>           # id from `list`, e.g. v4:1.2.3.4:443 or name:host:443
//!   sluice-rule inbound               # show inbound posture
//!   sluice-rule inbound-set on|off [tcp:PORT|udp:PORT ...]   # set inbound policy
//!   sluice-rule lockdown [status|on|off] [--force]   # arm/disarm fail-closed lockdown (#27)
//!
//! Lockdown recovery when the engine is DOWN (gRPC unavailable) uses the engine binary directly,
//! no daemon needed: `sudo sluice-engine lockdown off` (or `sudo systemctl start sluice-engine`).

use sluice_proto::{
    sluice_engine_client::SluiceEngineClient, InboundAllow, InboundPolicy, InboundQuery,
    ListRequest, Rule, RuleId,
};
use tonic::transport::{Endpoint, Uri};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let uds = std::env::var("SLUICE_ENGINE_UDS")
        .unwrap_or_else(|_| "/run/sluice/engine.sock".to_string());
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("list");

    let path = uds.clone();
    let connector = tower::service_fn(move |_: Uri| {
        let path = path.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(&path).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    let channel = Endpoint::try_from("http://127.0.0.1:50051")?
        .connect_with_connector(connector)
        .await?;
    let mut client = SluiceEngineClient::new(channel);

    match cmd {
        "block" => {
            let ip = args.get(2).cloned().unwrap_or_default();
            let port: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let ack = client
                .set_rule(Rule {
                    id: String::new(),
                    action: 1,
                    dst_ip: ip.clone(),
                    dst_port: port,
                    dst_host: String::new(),
                    derived_ips: 0,
                })
                .await?
                .into_inner();
            println!("block {ip}:{port} -> ok={} {}", ack.ok, ack.error);
            if !ack.ok {
                std::process::exit(1);
            }
        }
        // #E4.1: block by hostname (exact or *.suffix). The engine tracks its resolved IPs via DNS.
        "block-host" => {
            let host = args.get(2).cloned().unwrap_or_default();
            let port: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let ack = client
                .set_rule(Rule {
                    id: String::new(),
                    action: 1,
                    dst_ip: String::new(),
                    dst_port: port,
                    dst_host: host.clone(),
                    derived_ips: 0,
                })
                .await?
                .into_inner();
            println!("block-host {host}:{port} -> ok={} {}", ack.ok, ack.error);
            if !ack.ok {
                std::process::exit(1);
            }
        }
        "remove" => {
            let id = args.get(2).cloned().unwrap_or_default();
            let ack = client
                .remove_rule(RuleId { id: id.clone() })
                .await?
                .into_inner();
            println!("remove {id} -> ok={} {}", ack.ok, ack.error);
            if !ack.ok {
                std::process::exit(1);
            }
        }
        "inbound" => {
            let p = client
                .get_inbound_policy(InboundQuery {})
                .await?
                .into_inner();
            println!(
                "inbound: {}",
                if p.public {
                    "PUBLIC-NETWORK lockdown (allow-list suspended)"
                } else if p.enforce {
                    "ENFORCING"
                } else {
                    "observe"
                }
            );
            for a in p.allow {
                println!("  allow {}:{}", a.proto, a.port);
            }
        }
        "inbound-set" => {
            let force = args.iter().any(|a| a == "--force");
            let enforce = args.get(2).map(|s| s == "on").unwrap_or(false);
            let allow: Vec<InboundAllow> = args[3.min(args.len())..]
                .iter()
                .filter(|s| !s.starts_with("--")) // skip flags like --force
                .filter_map(|s| {
                    let (proto, port) = s.split_once(':')?;
                    Some(InboundAllow {
                        proto: proto.to_string(),
                        port: port.parse().ok()?,
                    })
                })
                .collect();
            // Safety guard (#41): enforcing with an EMPTY allow-list drops every inbound port —
            // including SSH — which is an easy way to lock yourself out of a remote box. Refuse
            // unless --force makes it a deliberate full lockdown.
            if enforce && allow.is_empty() && !force {
                eprintln!(
                    "refusing: 'inbound-set on' with no ports removes ALL allow rules (including \
                     SSH) and can lock you out.\n  give the ports to allow, e.g. \
                     `inbound-set on tcp:22 tcp:443`, or pass --force for a deliberate full lockdown."
                );
                std::process::exit(2);
            }
            // Preserve public-network mode (#38) + fail-closed lockdown (#27) — this subcommand
            // edits enforce/allow only.
            let cur = client
                .get_inbound_policy(InboundQuery {})
                .await
                .map(|r| r.into_inner())
                .ok();
            let ack = client
                .set_inbound_policy(InboundPolicy {
                    enforce,
                    allow,
                    public: cur.as_ref().map(|c| c.public).unwrap_or(false),
                    lockdown: cur.as_ref().map(|c| c.lockdown).unwrap_or(false),
                })
                .await?
                .into_inner();
            println!(
                "inbound-set enforce={enforce} -> ok={} {}",
                ack.ok, ack.error
            );
            if !ack.ok {
                std::process::exit(1);
            }
        }
        "lockdown" => {
            // Fail-closed lockdown (#27). This goes via the engine (it must be UP to toggle here);
            // when the engine is DOWN and the box is locked, recover with the direct, no-gRPC path:
            // `sudo sluice-engine lockdown off` (or `sudo systemctl start sluice-engine`).
            let sub = args.get(2).map(String::as_str).unwrap_or("status");
            let cur = client
                .get_inbound_policy(InboundQuery {})
                .await?
                .into_inner();
            match sub {
                "on" | "off" => {
                    let on = sub == "on";
                    let force = args.iter().any(|a| a == "--force");
                    // Guard (mirrors #41): arming lockdown with no TCP allow-list drops ALL new
                    // inbound (incl. SSH) whenever the engine is down — a remote lockout. Refuse
                    // unless --force (safe at a physical desktop).
                    let has_tcp = cur
                        .allow
                        .iter()
                        .any(|a| a.proto.eq_ignore_ascii_case("tcp"));
                    if on && !has_tcp && !force {
                        eprintln!(
                            "refusing: lockdown with no TCP inbound allow-list drops ALL new inbound \
                             (including SSH) whenever the engine is down.\n  add your port first \
                             (`inbound-set on tcp:22 …`), or pass --force at a physical desktop."
                        );
                        std::process::exit(2);
                    }
                    let ack = client
                        .set_inbound_policy(InboundPolicy {
                            enforce: cur.enforce,
                            allow: cur.allow,
                            public: cur.public,
                            lockdown: on,
                        })
                        .await?
                        .into_inner();
                    println!(
                        "lockdown {} -> ok={} {}",
                        if on { "enabled" } else { "disabled" },
                        ack.ok,
                        ack.error
                    );
                    if on && ack.ok {
                        println!(
                            "armed: the network fails closed whenever the engine is down. Recover \
                             with `sudo sluice-engine lockdown off` or `sudo systemctl start \
                             sluice-engine`."
                        );
                    }
                    if !ack.ok {
                        std::process::exit(1);
                    }
                }
                _ => {
                    println!(
                        "lockdown: {}",
                        if cur.lockdown {
                            "ENABLED (network fails closed whenever the engine is down)"
                        } else {
                            "disabled"
                        }
                    );
                }
            }
        }
        _ => {
            let list = client.list_rules(ListRequest {}).await?.into_inner();
            if list.rules.is_empty() {
                println!("(no rules)");
            }
            for r in list.rules {
                if !r.dst_host.is_empty() {
                    println!(
                        "{}  block {}:{} ({} IP{})",
                        r.id,
                        r.dst_host,
                        r.dst_port,
                        r.derived_ips,
                        if r.derived_ips == 1 { "" } else { "s" }
                    );
                } else {
                    println!("{}  block {}:{}", r.id, r.dst_ip, r.dst_port);
                }
            }
        }
    }
    Ok(())
}
