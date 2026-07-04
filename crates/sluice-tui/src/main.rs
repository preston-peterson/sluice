//! Sluice TUI (#24) — a headless terminal frontend for servers.
//!
//! It is a *second* gRPC client of the same root engine, dialing the same hardened Unix socket the
//! desktop app uses (`SO_PEERCRED`-gated to the owner uid or root). No Tauri, no WebKit — a small
//! static binary you run over SSH.
//!
//! Two panes (`Tab` to switch): the live **Feed** (block a selected connection with `b`, or the
//! whole host with `B`) and the **Rules** list (`u` removes the selected block, confirmed). `p`
//! toggles public-network lockdown, `/` filters the feed, `?` shows all keys. All enforcement stays
//! in the engine; this is just its client. `--plain` (or a non-TTY stdout) prints the feed as lines
//! instead of the full-screen UI.

use std::collections::VecDeque;
use std::io::{self, Stdout};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use ratatui::{
    crossterm::{
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
        terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
    },
    prelude::*,
    widgets::{Block, Cell, Clear, Paragraph, Row as TableRow, Table},
};
use tokio::sync::mpsc;

use sluice_proto::{
    sluice_engine_client::SluiceEngineClient, ConnEvent, InboundPolicy, InboundQuery, ListRequest,
    Rule, RuleId, WatchRequest,
};

/// The engine gRPC client, over the UDS transport.
type Client = SluiceEngineClient<tonic::transport::Channel>;

/// Default engine socket; overridable with `SLUICE_ENGINE_UDS` (matches the desktop app).
const DEFAULT_UDS: &str = "/run/sluice/engine.sock";
/// How many recent rows to keep in the scrollback ring.
const CAP: usize = 4000;

/// A rendered feed row (derived from a `ConnEvent`).
#[derive(Clone)]
struct FeedRow {
    time: String,
    inbound: bool,
    process: String,
    dest: String,   // host:port for display
    dst_ip: String, // raw IP — what a block rule keys on
    dst_port: u32,
    proto: String,
    block: bool,
}

/// One engine block rule, for the Rules pane.
#[derive(Clone)]
struct RuleRow {
    id: String,
    dst_ip: String,
    dst_port: u32,
}

/// Which pane has the keyboard.
#[derive(PartialEq, Clone, Copy)]
enum Pane {
    Feed,
    Rules,
}

/// A mutating request sent to the control task (its own gRPC client).
#[derive(Clone)]
enum Cmd {
    RefreshRules,
    RefreshInbound,
    Block { ip: String, port: u32 },
    Unblock { id: String },
    SetPublic(bool),
}

/// A confirmation the user must accept before a *relaxing* action runs (SEC-005).
struct Confirm {
    prompt: String,
    cmd: Cmd,
}

/// Everything that drives a redraw arrives on one channel.
enum Msg {
    Event(Box<ConnEvent>),
    Connected(bool),
    Input(KeyEvent),
    Tick,
    Rules(Vec<RuleRow>),
    Inbound {
        enforce: bool,
        public: bool,
        allow: usize,
    },
    Action {
        ok: bool,
        text: String,
    },
}

struct App {
    rows: VecDeque<FeedRow>,
    follow: bool,    // feed selection sticks to the newest row
    feed_sel: usize, // absolute index into rows
    view_top: usize, // absolute index of the top visible feed row (when not following)
    view_h: usize,   // feed viewport height in rows (kept in sync from the last draw)
    rules: Vec<RuleRow>,
    rule_sel: usize,
    focus: Pane,
    allowed: u64,
    blocked: u64,
    connected: bool,
    enforce: bool,
    public: bool,
    allow_n: usize,
    toast: Option<(String, bool)>, // (text, ok); cleared after a few ticks
    toast_ticks: u8,
    confirm: Option<Confirm>,
    filter: String,     // live feed filter (matches process / host / IP); empty = off
    filter_input: bool, // currently typing the filter
    help: bool,         // help overlay shown
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    quit: bool,
}

impl App {
    fn new(cmd_tx: mpsc::UnboundedSender<Cmd>) -> Self {
        Self {
            rows: VecDeque::with_capacity(CAP),
            follow: true,
            feed_sel: 0,
            view_top: 0,
            view_h: 20,
            rules: Vec::new(),
            rule_sel: 0,
            focus: Pane::Feed,
            allowed: 0,
            blocked: 0,
            connected: false,
            enforce: false,
            public: false,
            allow_n: 0,
            toast: None,
            toast_ticks: 0,
            confirm: None,
            filter: String::new(),
            filter_input: false,
            help: false,
            cmd_tx,
            quit: false,
        }
    }

    /// Whether a feed row passes the active filter (case-insensitive substring over process, the
    /// resolved host, and the raw IP). Empty filter matches everything.
    fn matches(&self, r: &FeedRow) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let q = self.filter.to_lowercase();
        r.process.to_lowercase().contains(&q)
            || r.dest.to_lowercase().contains(&q)
            || r.dst_ip.to_lowercase().contains(&q)
    }

    /// The feed row an action (block) applies to: the selection normally, or — when a filter is
    /// active — the newest matching row (the filtered view follows the latest match).
    fn act_row(&self) -> Option<&FeedRow> {
        if self.filter.is_empty() {
            self.rows.get(self.feed_sel)
        } else {
            self.rows.iter().rev().find(|r| self.matches(r))
        }
    }

    fn send(&self, cmd: Cmd) {
        let _ = self.cmd_tx.send(cmd);
    }

    fn set_toast(&mut self, text: String, ok: bool) {
        self.toast = Some((text, ok));
        self.toast_ticks = 6; // ~3s at the 500ms tick
    }

    fn tick(&mut self) {
        if self.toast_ticks > 0 {
            self.toast_ticks -= 1;
            if self.toast_ticks == 0 {
                self.toast = None;
            }
        }
    }

    /// Apply one incoming message to the state (no drawing).
    fn handle(&mut self, msg: Msg, page: usize) {
        match msg {
            Msg::Event(ev) => self.push(&ev),
            Msg::Connected(b) => {
                self.connected = b;
                if b {
                    // Engine came up (or came back) — refresh the control-plane views.
                    self.send(Cmd::RefreshRules);
                    self.send(Cmd::RefreshInbound);
                }
            }
            Msg::Input(k) => self.key(k, page),
            Msg::Tick => self.tick(),
            Msg::Rules(rules) => {
                if self.rule_sel >= rules.len() {
                    self.rule_sel = rules.len().saturating_sub(1);
                }
                self.rules = rules;
            }
            Msg::Inbound {
                enforce,
                public,
                allow,
            } => {
                self.enforce = enforce;
                self.public = public;
                self.allow_n = allow;
            }
            Msg::Action { ok, text } => self.set_toast(text, ok),
        }
    }

    fn push(&mut self, ev: &ConnEvent) {
        if ev.verdict == 1 {
            self.blocked += 1;
        } else {
            self.allowed += 1;
        }
        self.rows.push_back(FeedRow {
            time: ev_time(ev),
            inbound: ev.inbound,
            process: proc_name(ev),
            dest: dest_str(ev),
            dst_ip: ev.dst_ip.clone(),
            dst_port: ev.dst_port,
            proto: proto_name(ev),
            block: ev.verdict == 1,
        });
        while self.rows.len() > CAP {
            self.rows.pop_front();
            // Every index shifts down by one; move the anchors with it so a paused view stays put.
            self.feed_sel = self.feed_sel.saturating_sub(1);
            self.view_top = self.view_top.saturating_sub(1);
        }
        if self.follow {
            self.feed_sel = self.rows.len().saturating_sub(1);
        }
    }

    fn nav(&mut self, delta: isize) {
        match self.focus {
            Pane::Feed => {
                let n = self.rows.len();
                if n == 0 {
                    return;
                }
                let h = self.view_h.max(1);
                // While following, the viewport is pinned to the bottom — seed view_top there before
                // moving, so the first scroll-up starts from what's on screen.
                if self.follow {
                    self.view_top = n.saturating_sub(h);
                }
                let next = (self.feed_sel.min(n - 1) as isize + delta).clamp(0, n as isize - 1);
                self.feed_sel = next as usize;
                self.follow = self.feed_sel == n - 1;
                // Scroll the viewport only when the selection would leave it.
                if self.feed_sel < self.view_top {
                    self.view_top = self.feed_sel;
                } else if self.feed_sel >= self.view_top + h {
                    self.view_top = self.feed_sel + 1 - h;
                }
                if self.follow {
                    self.view_top = n.saturating_sub(h);
                }
            }
            Pane::Rules => {
                let n = self.rules.len();
                if n == 0 {
                    return;
                }
                let next = (self.rule_sel.min(n - 1) as isize + delta).clamp(0, n as isize - 1);
                self.rule_sel = next as usize;
            }
        }
    }

    fn jump(&mut self, top: bool) {
        match self.focus {
            Pane::Feed => {
                let h = self.view_h.max(1);
                if top {
                    self.feed_sel = 0;
                    self.follow = false;
                    self.view_top = 0;
                } else {
                    self.feed_sel = self.rows.len().saturating_sub(1);
                    self.follow = true;
                    self.view_top = self.rows.len().saturating_sub(h);
                }
            }
            Pane::Rules => {
                self.rule_sel = if top {
                    0
                } else {
                    self.rules.len().saturating_sub(1)
                };
            }
        }
    }

    /// `b` = block this connection (ip:port); `B` = block the whole host (ip, any port). Both are
    /// tightening, so they apply immediately.
    fn block_selected(&mut self, whole_host: bool) {
        if self.focus != Pane::Feed {
            self.set_toast("press Tab to focus the Feed, then block".into(), false);
            return;
        }
        let Some(row) = self.act_row() else {
            return;
        };
        if row.dst_ip.is_empty() {
            self.set_toast("no IP on this row to block".into(), false);
            return;
        }
        let port = if whole_host { 0 } else { row.dst_port };
        self.send(Cmd::Block {
            ip: row.dst_ip.clone(),
            port,
        });
    }

    /// `u` = remove the selected rule (a relaxation → confirm, SEC-005).
    fn unblock_selected(&mut self) {
        if self.focus != Pane::Rules {
            self.set_toast("press Tab to focus Rules, then remove".into(), false);
            return;
        }
        let Some(r) = self.rules.get(self.rule_sel) else {
            return;
        };
        let label = if r.dst_port == 0 {
            format!("{} (any port)", r.dst_ip)
        } else {
            format!("{}:{}", r.dst_ip, r.dst_port)
        };
        self.confirm = Some(Confirm {
            prompt: format!("Remove block on {label}?"),
            cmd: Cmd::Unblock { id: r.id.clone() },
        });
    }

    /// `p` = toggle public-network lockdown. On is a tightening (immediate); off is a relaxation.
    fn toggle_public(&mut self) {
        if !self.public {
            self.send(Cmd::SetPublic(true));
        } else {
            self.confirm = Some(Confirm {
                prompt: format!(
                    "Leave public-network lockdown? {} allow-rule(s) return.",
                    self.allow_n
                ),
                cmd: Cmd::SetPublic(false),
            });
        }
    }

    fn key(&mut self, k: KeyEvent, page: usize) {
        // Modal layers capture input first: help overlay, filter editing, then a confirm.
        if self.help {
            self.help = false; // any key dismisses help
            return;
        }
        if self.filter_input {
            match k.code {
                KeyCode::Enter => self.filter_input = false, // apply, keep the filter
                KeyCode::Esc => {
                    self.filter.clear();
                    self.filter_input = false;
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            return;
        }
        if self.confirm.is_some() {
            match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    if let Some(cf) = self.confirm.take() {
                        self.send(cf.cmd);
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.confirm = None,
                _ => {}
            }
            return;
        }
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            // Esc clears an active filter first, else quits.
            KeyCode::Esc => {
                if self.filter.is_empty() {
                    self.quit = true;
                } else {
                    self.filter.clear();
                }
            }
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => self.quit = true,
            KeyCode::Char('/') => self.filter_input = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = if self.focus == Pane::Feed {
                    Pane::Rules
                } else {
                    Pane::Feed
                };
            }
            KeyCode::Char(' ') => {
                self.follow = !self.follow;
                let n = self.rows.len();
                if self.follow {
                    self.feed_sel = n.saturating_sub(1);
                } else {
                    // Pause: freeze the viewport exactly where it is (the current bottom).
                    self.view_top = n.saturating_sub(self.view_h.max(1));
                    self.feed_sel = n.saturating_sub(1);
                }
            }
            KeyCode::Up => self.nav(-1),
            KeyCode::Down => self.nav(1),
            KeyCode::PageUp => self.nav(-(page as isize)),
            KeyCode::PageDown => self.nav(page as isize),
            KeyCode::Home | KeyCode::Char('g') => self.jump(true),
            KeyCode::End | KeyCode::Char('G') => self.jump(false),
            KeyCode::Char('b') => self.block_selected(false),
            KeyCode::Char('B') => self.block_selected(true),
            KeyCode::Char('u') => self.unblock_selected(),
            KeyCode::Char('p') => self.toggle_public(),
            KeyCode::Char('r') => {
                self.send(Cmd::RefreshRules);
                self.send(Cmd::RefreshInbound);
            }
            _ => {}
        }
    }
}

/// Basename of the connecting process (or `—` when the engine has no attribution).
fn proc_name(ev: &ConnEvent) -> String {
    let p = if !ev.process_path.is_empty() {
        ev.process_path
            .rsplit('/')
            .next()
            .unwrap_or(&ev.process_path)
    } else {
        ev.comm.as_str()
    };
    if p.is_empty() {
        "—".to_string()
    } else {
        p.to_string()
    }
}

/// `host:port`, preferring the resolved name over the raw IP.
fn dest_str(ev: &ConnEvent) -> String {
    let host = if !ev.dst_host.is_empty() {
        &ev.dst_host
    } else {
        &ev.dst_ip
    };
    format!("{host}:{}", ev.dst_port)
}

fn proto_name(ev: &ConnEvent) -> String {
    if ev.protocol.is_empty() {
        "tcp".into()
    } else {
        ev.protocol.clone()
    }
}

fn ev_time(ev: &ConnEvent) -> String {
    Local
        .timestamp_millis_opt(ev.at_unix_ms as i64)
        .single()
        .map(|d| d.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| Local::now().format("%H:%M:%S").to_string())
}

/// Headless line mode (`--plain`, or auto when stdout isn't a TTY): stream events as plain lines —
/// pipe-friendly (`sluice-tui --plain | grep -i block`), and works where a full-screen TUI can't.
async fn run_plain(uds: &str) -> Result<()> {
    let mut client = engine_connect(uds)
        .await
        .with_context(|| format!("connect to engine at {uds}"))?;
    let mut stream = client
        .watch_connections(WatchRequest {})
        .await
        .context("WatchConnections")?
        .into_inner();
    eprintln!("sluice-tui: connected to {uds} — streaming (Ctrl-C to stop)");
    while let Some(ev) = stream.message().await? {
        let dir = if ev.inbound { "IN " } else { "OUT" };
        let verdict = if ev.verdict == 1 { "BLOCK" } else { "allow" };
        println!(
            "{}  {dir}  {verdict:<5}  {:<22.22}  {}  {}",
            ev_time(&ev),
            proc_name(&ev),
            dest_str(&ev),
            proto_name(&ev),
        );
    }
    Ok(())
}

fn to_rule_rows(rules: Vec<Rule>) -> Vec<RuleRow> {
    rules
        .into_iter()
        .map(|r| RuleRow {
            id: r.id,
            // #E4.1: a name-rule shows the host (with its live IP count) instead of a single IP.
            dst_ip: if !r.dst_host.is_empty() {
                if r.derived_ips > 0 {
                    format!("{} ({} IPs)", r.dst_host, r.derived_ips)
                } else {
                    r.dst_host
                }
            } else {
                r.dst_ip
            },
            dst_port: r.dst_port,
        })
        .collect()
}

/// The control channel: a second gRPC client that runs mutating/refresh commands (SetRule,
/// RemoveRule, SetInboundPolicy) and reports results + refreshed state back to the UI.
async fn control_task(
    uds: String,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    tx: mpsc::Sender<Msg>,
) {
    let mut client: Option<Client> = None;
    while let Some(cmd) = cmd_rx.recv().await {
        if client.is_none() {
            match engine_connect(&uds).await {
                Ok(c) => client = Some(c),
                Err(e) => {
                    let _ = tx
                        .send(Msg::Action {
                            ok: false,
                            text: format!("engine unreachable: {e}"),
                        })
                        .await;
                    continue;
                }
            }
        }
        let c = client.as_mut().unwrap();
        if let Err(e) = run_cmd(c, cmd, &tx).await {
            let _ = tx
                .send(Msg::Action {
                    ok: false,
                    text: format!("{e:#}"),
                })
                .await;
            client = None; // drop the connection so the next command reconnects
        }
    }
}

async fn run_cmd(c: &mut Client, cmd: Cmd, tx: &mpsc::Sender<Msg>) -> Result<()> {
    match cmd {
        Cmd::RefreshRules => {
            let list = c.list_rules(ListRequest {}).await?.into_inner();
            tx.send(Msg::Rules(to_rule_rows(list.rules))).await.ok();
        }
        Cmd::RefreshInbound => {
            let p = c.get_inbound_policy(InboundQuery {}).await?.into_inner();
            tx.send(Msg::Inbound {
                enforce: p.enforce,
                public: p.public,
                allow: p.allow.len(),
            })
            .await
            .ok();
        }
        Cmd::Block { ip, port } => {
            let ack = c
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
            let label = if port == 0 {
                format!("{ip} (any port)")
            } else {
                format!("{ip}:{port}")
            };
            tx.send(action_msg(ack.ok, format!("blocked {label}"), ack.error))
                .await
                .ok();
            let list = c.list_rules(ListRequest {}).await?.into_inner();
            tx.send(Msg::Rules(to_rule_rows(list.rules))).await.ok();
        }
        Cmd::Unblock { id } => {
            let ack = c.remove_rule(RuleId { id: id.clone() }).await?.into_inner();
            tx.send(action_msg(ack.ok, "block removed".into(), ack.error))
                .await
                .ok();
            let list = c.list_rules(ListRequest {}).await?.into_inner();
            tx.send(Msg::Rules(to_rule_rows(list.rules))).await.ok();
        }
        Cmd::SetPublic(on) => {
            // Preserve enforce + the allow-list + lockdown (#27); only flip public (the engine
            // suspends the list). set_inbound_policy replaces the WHOLE posture, so pass them all.
            let cur = c.get_inbound_policy(InboundQuery {}).await?.into_inner();
            let ack = c
                .set_inbound_policy(InboundPolicy {
                    enforce: cur.enforce,
                    allow: cur.allow,
                    public: on,
                    lockdown: cur.lockdown,
                })
                .await?
                .into_inner();
            let text = if on {
                "public-network lockdown ON"
            } else {
                "public-network lockdown off"
            };
            tx.send(action_msg(ack.ok, text.into(), ack.error))
                .await
                .ok();
            let p = c.get_inbound_policy(InboundQuery {}).await?.into_inner();
            tx.send(Msg::Inbound {
                enforce: p.enforce,
                public: p.public,
                allow: p.allow.len(),
            })
            .await
            .ok();
        }
    }
    Ok(())
}

/// Turn an ack into an Action message: the success text, or the engine's refusal reason.
fn action_msg(ok: bool, ok_text: String, err: String) -> Msg {
    if ok {
        Msg::Action {
            ok: true,
            text: ok_text,
        }
    } else {
        Msg::Action {
            ok: false,
            text: if err.is_empty() {
                "refused".into()
            } else {
                err
            },
        }
    }
}

/// Dial the engine's Unix socket (same connector the desktop client uses).
async fn engine_connect(uds: &str) -> Result<Client> {
    use tonic::transport::{Endpoint, Uri};
    let path = uds.to_string();
    let connector = tower::service_fn(move |_: Uri| {
        let path = path.clone();
        async move {
            let stream = tokio::net::UnixStream::connect(&path).await?;
            Ok::<_, io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    let channel = Endpoint::try_from("http://127.0.0.1:50051")?
        .connect_with_connector(connector)
        .await?;
    Ok(SluiceEngineClient::new(channel))
}

/// Stream connection events to the UI, reconnecting if the engine restarts.
async fn stream_task(uds: String, feed_tx: mpsc::Sender<Msg>, ui_tx: mpsc::Sender<Msg>) {
    loop {
        // Ignore the error kind — any stream end (engine restart, connect failure) means "reconnect".
        let _ = run_stream(&uds, &feed_tx, &ui_tx).await;
        if ui_tx.send(Msg::Connected(false)).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// Connection-state changes go on the priority (ui) channel; the high-volume event stream goes on the
// feed channel, so a flood of events can never delay a "connected/offline" flip.
async fn run_stream(
    uds: &str,
    feed_tx: &mpsc::Sender<Msg>,
    ui_tx: &mpsc::Sender<Msg>,
) -> Result<()> {
    let mut client = engine_connect(uds).await.context("connect")?;
    let mut stream = client
        .watch_connections(WatchRequest {})
        .await
        .context("watch")?
        .into_inner();
    ui_tx.send(Msg::Connected(true)).await.ok();
    while let Some(ev) = stream.message().await? {
        if feed_tx.send(Msg::Event(Box::new(ev))).await.is_err() {
            break;
        }
    }
    Ok(())
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut out = io::stdout();
    execute!(out, EnterAlternateScreen)?;
    Ok(Terminal::new(CrosstermBackend::new(out))?)
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen);
}

const COL_TIME: u16 = 8;
const COL_DIR: u16 = 3;
const COL_PROC: u16 = 22;
const COL_PROTO: u16 = 5;
const COL_VERDICT: u16 = 9;

const SEL_BG: Color = Color::Rgb(0x1d, 0x3a, 0x5f);

fn ui(f: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(1), // status
        Constraint::Min(5),    // feed
        Constraint::Length(7), // rules
        Constraint::Length(1), // keybar
    ])
    .split(f.area());
    render_status(f, app, chunks[0]);
    render_feed(f, app, chunks[1]);
    render_rules(f, app, chunks[2]);
    render_keybar(f, app, chunks[3]);
    if let Some(cf) = &app.confirm {
        render_confirm(f, cf);
    }
    if app.help {
        render_help(f);
    }
}

fn render_status(f: &mut Frame, app: &App, area: Rect) {
    let sep = || Span::styled(" │ ", Style::default().fg(Color::DarkGray));
    let posture = if app.public {
        Span::styled("🔒 PUBLIC", Style::default().fg(Color::Yellow).bold())
    } else if app.enforce {
        Span::styled("ENFORCING", Style::default().fg(Color::Yellow))
    } else {
        Span::styled("observe", Style::default().fg(Color::DarkGray))
    };
    let mut spans = vec![
        // A bullseye glyph echoing the GUI's concentric-ring icon (blue rings, bright core).
        Span::styled("◎", Style::default().fg(Color::LightBlue)),
        Span::styled(" Sluice", Style::default().fg(Color::White).bold()),
        sep(),
        Span::raw("engine "),
        Span::styled(
            "●",
            Style::default().fg(if app.connected {
                Color::Green
            } else {
                Color::Red
            }),
        ),
        sep(),
        Span::raw("inbound "),
        posture,
        sep(),
        Span::styled(
            format!("{} allowed", app.allowed),
            Style::default().fg(Color::Green),
        ),
        Span::styled(" · ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{} blocked", app.blocked),
            Style::default().fg(Color::Red),
        ),
        sep(),
    ];
    // A recent action toast sits where the clock normally is.
    if let Some((text, ok)) = &app.toast {
        let c = if *ok { Color::Green } else { Color::Red };
        let mark = if *ok { "✓ " } else { "✗ " };
        spans.push(Span::styled(
            format!("{mark}{text}"),
            Style::default().fg(c).bold(),
        ));
    } else {
        spans.push(Span::styled(
            Local::now().format("%H:%M:%S").to_string(),
            Style::default().fg(Color::DarkGray),
        ));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_feed(f: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == Pane::Feed;
    let visible = area.height.saturating_sub(3).max(1) as usize; // borders + header
    let filtering = !app.filter.is_empty();

    // Rows to draw + which drawn row is the action target (highlighted). Filtering shows the newest
    // matches and targets the last one; otherwise the viewport-anchored selection.
    let (shown, sel_in_shown): (Vec<&FeedRow>, Option<usize>) = if filtering {
        let matches: Vec<&FeedRow> = app.rows.iter().filter(|r| app.matches(r)).collect();
        let start = matches.len().saturating_sub(visible);
        let slice = matches[start..].to_vec();
        let sel = slice.len().checked_sub(1);
        (slice, sel)
    } else {
        let n = app.rows.len();
        let start = if app.follow {
            n.saturating_sub(visible)
        } else {
            app.view_top.min(n.saturating_sub(visible))
        };
        let slice: Vec<&FeedRow> = app.rows.iter().skip(start).take(visible).collect();
        let sel = app.feed_sel.checked_sub(start).filter(|&i| i < slice.len());
        (slice, sel)
    };

    let rows: Vec<TableRow> = shown
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let dir = if r.inbound {
                Span::styled("⬇", Style::default().fg(Color::Yellow))
            } else {
                Span::styled("→", Style::default().fg(Color::Cyan))
            };
            let verdict = if r.block {
                Span::styled("✗ block", Style::default().fg(Color::Red).bold())
            } else {
                Span::styled("✓ allow", Style::default().fg(Color::Green))
            };
            let row = TableRow::new(vec![
                Cell::from(Span::styled(
                    r.time.clone(),
                    Style::default().fg(Color::DarkGray),
                )),
                Cell::from(dir),
                Cell::from(Span::styled(
                    r.process.clone(),
                    Style::default().fg(Color::White),
                )),
                Cell::from(Span::styled(
                    r.dest.clone(),
                    Style::default().fg(Color::LightBlue),
                )),
                Cell::from(Span::styled(
                    r.proto.clone(),
                    Style::default().fg(Color::DarkGray),
                )),
                Cell::from(verdict),
            ]);
            if focused && Some(i) == sel_in_shown {
                row.style(Style::default().bg(SEL_BG))
            } else {
                row
            }
        })
        .collect();
    let header = TableRow::new(
        ["time", "dir", "process", "destination", "proto", "verdict"]
            .into_iter()
            .map(|h| Cell::from(Span::styled(h, Style::default().fg(Color::DarkGray)))),
    );
    let title = if filtering {
        let n = app.rows.iter().filter(|r| app.matches(r)).count();
        format!(" Feed — filter “{}”  ({n} match) ", app.filter)
    } else if app.follow {
        " Feed — live ".to_string()
    } else {
        " Feed — paused ".to_string()
    };
    let border = if focused {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let table = Table::new(
        rows,
        [
            Constraint::Length(COL_TIME),
            Constraint::Length(COL_DIR),
            Constraint::Length(COL_PROC),
            Constraint::Min(20),
            Constraint::Length(COL_PROTO),
            Constraint::Length(COL_VERDICT),
        ],
    )
    .header(header)
    .block(
        Block::bordered()
            .border_style(Style::default().fg(border))
            .title(Span::styled(title, Style::default().fg(border).bold())),
    )
    .column_spacing(1);
    f.render_widget(table, area);
}

fn render_rules(f: &mut Frame, app: &App, area: Rect) {
    let focused = app.focus == Pane::Rules;
    let border = if focused {
        Color::Cyan
    } else {
        Color::DarkGray
    };
    let visible = area.height.saturating_sub(2).max(1) as usize;
    let lines: Vec<Line> = if app.rules.is_empty() {
        vec![Line::from(Span::styled(
            "  no block rules — select a Feed row and press b (or B for the whole host)",
            Style::default().fg(Color::DarkGray).italic(),
        ))]
    } else {
        let start = if app.rule_sel >= visible {
            app.rule_sel + 1 - visible
        } else {
            0
        };
        app.rules
            .iter()
            .enumerate()
            .skip(start)
            .take(visible)
            .map(|(i, r)| {
                let label = if r.dst_port == 0 {
                    format!("{} (any port)", r.dst_ip)
                } else {
                    format!("{}:{}", r.dst_ip, r.dst_port)
                };
                let line = Line::from(vec![
                    Span::styled(" DENY ", Style::default().fg(Color::Red).bold()),
                    Span::styled("any → ", Style::default().fg(Color::DarkGray)),
                    Span::styled(label, Style::default().fg(Color::LightBlue)),
                ]);
                if focused && i == app.rule_sel {
                    line.style(Style::default().bg(SEL_BG))
                } else {
                    line
                }
            })
            .collect()
    };
    let title = format!(" Rules ({}) ", app.rules.len());
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .border_style(Style::default().fg(border))
                .title(Span::styled(title, Style::default().fg(border).bold())),
        ),
        area,
    );
}

fn render_keybar(f: &mut Frame, app: &App, area: Rect) {
    // While typing a filter, the keybar becomes the input line.
    if app.filter_input {
        let line = Line::from(vec![
            Span::styled("/", Style::default().fg(Color::Cyan).bold()),
            Span::styled(app.filter.clone(), Style::default().fg(Color::White)),
            Span::styled("▌", Style::default().fg(Color::Cyan)),
            Span::styled(
                "   Enter apply · Esc clear",
                Style::default().fg(Color::DarkGray).italic(),
            ),
        ]);
        f.render_widget(Paragraph::new(line), area);
        return;
    }
    let mut k: Vec<Span> = Vec::new();
    let mut add = |key: &str, d: String| {
        k.push(Span::styled(
            key.to_string(),
            Style::default().fg(Color::Gray).bold(),
        ));
        k.push(Span::styled(
            format!(" {d}   "),
            Style::default().fg(Color::DarkGray),
        ));
    };
    add("q", "quit".into());
    add(
        "Tab",
        if app.focus == Pane::Feed {
            "→Rules".into()
        } else {
            "→Feed".into()
        },
    );
    if app.focus == Pane::Feed {
        add("b", "block".into());
        add("B", "host".into());
    } else {
        add("u", "unblock".into());
    }
    add(
        "p",
        if app.public {
            "public off".into()
        } else {
            "public on".into()
        },
    );
    add("/", "filter".into());
    add("?", "help".into());
    f.render_widget(Paragraph::new(Line::from(k)), area);
}

fn render_help(f: &mut Frame) {
    let area = centered_rect(52, 17, f.area());
    f.render_widget(Clear, area);
    let key = |k: &str| {
        Span::styled(
            format!("  {k:<10}"),
            Style::default().fg(Color::Cyan).bold(),
        )
    };
    let dsc = |d: &str| Span::styled(d.to_string(), Style::default().fg(Color::Gray));
    let row = |k: &str, d: &str| Line::from(vec![key(k), dsc(d)]);
    let lines = vec![
        row("Tab", "switch Feed / Rules pane"),
        row("↑ ↓", "move the selection"),
        row("PgUp/Dn", "page the selection"),
        row("Home/End", "jump to top / latest"),
        row("space", "pause / resume the feed"),
        row("/", "filter the feed (Enter apply, Esc clear)"),
        row("b", "block the selected connection (ip:port)"),
        row("B", "block the whole host (ip, any port)"),
        row("u", "remove the selected rule (Rules pane)"),
        row("p", "toggle public-network lockdown"),
        row("r", "refresh rules + inbound state"),
        row("q", "quit"),
        Line::from(""),
        Line::from(Span::styled(
            "  any key to close",
            Style::default().fg(Color::DarkGray).italic(),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .border_style(Style::default().fg(Color::Cyan))
                .title(Span::styled(
                    " Keys ",
                    Style::default().fg(Color::Cyan).bold(),
                )),
        ),
        area,
    );
}

fn render_confirm(f: &mut Frame, cf: &Confirm) {
    let w = (cf.prompt.chars().count() as u16 + 6).clamp(30, f.area().width.saturating_sub(4));
    let area = centered_rect(w, 5, f.area());
    f.render_widget(Clear, area);
    let text = vec![
        Line::from(Span::styled(
            cf.prompt.clone(),
            Style::default().fg(Color::White),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("[y]", Style::default().fg(Color::Green).bold()),
            Span::raw(" yes    "),
            Span::styled("[n]", Style::default().fg(Color::Red).bold()),
            Span::raw(" no"),
        ]),
    ];
    f.render_widget(
        Paragraph::new(text).alignment(Alignment::Center).block(
            Block::bordered()
                .border_style(Style::default().fg(Color::Yellow))
                .title(Span::styled(
                    " Confirm ",
                    Style::default().fg(Color::Yellow).bold(),
                )),
        ),
        area,
    );
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    use std::io::IsTerminal;
    let uds = std::env::var("SLUICE_ENGINE_UDS").unwrap_or_else(|_| DEFAULT_UDS.to_string());

    // Headless line mode: explicit --plain/-p, or automatically when stdout is redirected (piped,
    // logged, or run non-interactively). Otherwise the full-screen TUI.
    let plain = std::env::args()
        .skip(1)
        .any(|a| a == "--plain" || a == "-p")
        || !std::io::stdout().is_terminal();
    if plain {
        return run_plain(&uds).await;
    }

    // Restore the terminal even on panic, so a crash never leaves the shell in raw mode.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));

    let mut terminal = setup_terminal()?;
    // Two channels so a flooding feed can never starve input: the high-volume event stream has its
    // own channel; keys, control results, connection state, and ticks share a small PRIORITY channel
    // the main loop drains first (biased select). Fixes laggy keypresses on a busy engine.
    let (feed_tx, mut feed_rx) = mpsc::channel::<Msg>(4096);
    let (ui_tx, mut ui_rx) = mpsc::channel::<Msg>(256);
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel::<Cmd>();

    tokio::spawn(stream_task(uds.clone(), feed_tx, ui_tx.clone()));
    tokio::spawn(control_task(uds, cmd_rx, ui_tx.clone()));

    // Blocking key reader on its own thread → the priority channel.
    {
        let itx = ui_tx.clone();
        std::thread::spawn(move || loop {
            match event::poll(Duration::from_millis(200)) {
                Ok(true) => {
                    if let Ok(Event::Key(k)) = event::read() {
                        if k.kind == KeyEventKind::Press
                            && itx.blocking_send(Msg::Input(k)).is_err()
                        {
                            break;
                        }
                    }
                }
                Ok(false) => {}
                Err(_) => break,
            }
        });
    }

    // Half-second tick so the clock advances even when idle.
    {
        let ttx = ui_tx.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(500));
            loop {
                iv.tick().await;
                if ttx.send(Msg::Tick).await.is_err() {
                    break;
                }
            }
        });
    }

    let mut app = App::new(cmd_tx);
    let page = 10usize;
    // Feed viewport height = terminal rows minus the status(1) + rules(7) + keybar(1) chrome and the
    // feed's own border(2) + header(1). Kept current so scroll math matches what's drawn.
    let sync_view_h = |app: &mut App, term: &Terminal<CrosstermBackend<Stdout>>| {
        if let Ok(sz) = term.size() {
            app.view_h = (sz.height as usize).saturating_sub(12).max(1);
        }
    };
    sync_view_h(&mut app, &terminal);
    // Load the current rules + inbound posture up front.
    app.send(Cmd::RefreshRules);
    app.send(Cmd::RefreshInbound);
    terminal.draw(|f| ui(f, &app))?;
    loop {
        // Priority channel first (keys/control/state), then feed. Drain each so a burst coalesces
        // into ONE redraw.
        tokio::select! {
            biased;
            Some(msg) = ui_rx.recv() => {
                app.handle(msg, page);
                while let Ok(m) = ui_rx.try_recv() {
                    app.handle(m, page);
                }
            }
            Some(msg) = feed_rx.recv() => {
                app.handle(msg, page);
                while let Ok(m) = feed_rx.try_recv() {
                    app.handle(m, page);
                }
            }
            else => break,
        }
        if app.quit {
            break;
        }
        sync_view_h(&mut app, &terminal);
        terminal.draw(|f| ui(f, &app))?;
    }

    restore_terminal();
    Ok(())
}
