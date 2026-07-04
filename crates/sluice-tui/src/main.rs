//! Sluice TUI (#24) — a headless terminal frontend for servers.
//!
//! It is a *second* gRPC client of the same root engine, dialing the same hardened Unix socket the
//! desktop app uses (`SO_PEERCRED`-gated to the owner uid or root). No Tauri, no WebKit — a small
//! static binary you run over SSH. Read-only by design here; it changes nothing.
//!
//! **Phase 1 (this):** the live connection feed. Rules editing and the inbound/public toggle land in
//! phase 2. Run it against a running engine: `sluice-tui` (as the owner uid, or `sudo` on a server).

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
    widgets::{Block, Cell, Paragraph, Row as TableRow, Table},
};
use tokio::sync::mpsc;

use sluice_proto::{sluice_engine_client::SluiceEngineClient, ConnEvent, WatchRequest};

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
    dest: String,
    proto: String,
    block: bool,
}

/// Everything that drives a redraw arrives on one channel.
enum Msg {
    Event(Box<ConnEvent>),
    Connected(bool),
    Input(KeyEvent),
    Tick,
}

struct App {
    rows: VecDeque<FeedRow>,
    follow: bool,  // stick to the newest row
    offset: usize, // rows scrolled up from the bottom (only meaningful when !follow)
    allowed: u64,
    blocked: u64,
    connected: bool,
    quit: bool,
}

impl App {
    fn new() -> Self {
        Self {
            rows: VecDeque::with_capacity(CAP),
            follow: true,
            offset: 0,
            allowed: 0,
            blocked: 0,
            connected: false,
            quit: false,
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
            proto: proto_name(ev),
            block: ev.verdict == 1,
        });
        while self.rows.len() > CAP {
            self.rows.pop_front();
        }
        if self.follow {
            self.offset = 0;
        }
    }

    fn max_offset(&self, visible: usize) -> usize {
        self.rows.len().saturating_sub(visible)
    }

    fn key(&mut self, k: KeyEvent, page: usize) {
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => self.quit = true,
            KeyCode::Char(' ') => {
                self.follow = !self.follow;
                if self.follow {
                    self.offset = 0;
                }
            }
            KeyCode::Up => {
                self.follow = false;
                self.offset += 1;
            }
            KeyCode::Down => {
                self.offset = self.offset.saturating_sub(1);
                if self.offset == 0 {
                    self.follow = true;
                }
            }
            KeyCode::PageUp => {
                self.follow = false;
                self.offset += page;
            }
            KeyCode::PageDown => {
                self.offset = self.offset.saturating_sub(page);
                if self.offset == 0 {
                    self.follow = true;
                }
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.follow = false;
                self.offset = usize::MAX; // clamped against max_offset at draw time
            }
            KeyCode::End | KeyCode::Char('G') => {
                self.follow = true;
                self.offset = 0;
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

/// Dial the engine's Unix socket (same connector the desktop client uses).
async fn engine_connect(uds: &str) -> Result<SluiceEngineClient<tonic::transport::Channel>> {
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
async fn stream_task(uds: String, tx: mpsc::Sender<Msg>) {
    loop {
        // Ignore the error kind — any stream end (engine restart, connect failure) means "reconnect".
        let _ = run_stream(&uds, &tx).await;
        if tx.send(Msg::Connected(false)).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn run_stream(uds: &str, tx: &mpsc::Sender<Msg>) -> Result<()> {
    let mut client = engine_connect(uds).await.context("connect")?;
    let mut stream = client
        .watch_connections(WatchRequest {})
        .await
        .context("watch")?
        .into_inner();
    tx.send(Msg::Connected(true)).await.ok();
    while let Some(ev) = stream.message().await? {
        if tx.send(Msg::Event(Box::new(ev))).await.is_err() {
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

fn ui(f: &mut Frame, app: &App) {
    let chunks = Layout::vertical([
        Constraint::Length(1), // status
        Constraint::Min(3),    // feed
        Constraint::Length(1), // keybar
    ])
    .split(f.area());

    // ---- status line ----
    let dot = if app.connected {
        Span::styled("●", Style::default().fg(Color::Green))
    } else {
        Span::styled("●", Style::default().fg(Color::Red))
    };
    let state = if app.follow {
        Span::styled("following", Style::default().fg(Color::Green))
    } else {
        Span::styled("scrolled", Style::default().fg(Color::Yellow))
    };
    let sep = || Span::styled(" │ ", Style::default().fg(Color::DarkGray));
    let status = Line::from(vec![
        Span::styled("▚ Sluice", Style::default().fg(Color::White).bold()),
        sep(),
        Span::raw("engine "),
        dot,
        Span::styled(
            if app.connected {
                " connected"
            } else {
                " offline"
            },
            Style::default().fg(Color::Gray),
        ),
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
        state,
        sep(),
        Span::styled(
            Local::now().format("%H:%M:%S").to_string(),
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    f.render_widget(Paragraph::new(status), chunks[0]);

    // ---- feed ----
    let feed_area = chunks[1];
    let visible = feed_area.height.saturating_sub(3).max(1) as usize; // borders + header
    let total = app.rows.len();
    let offset = app.offset.min(app.max_offset(visible));
    let end = total.saturating_sub(offset);
    let start = end.saturating_sub(visible);

    let rows = app.rows.iter().skip(start).take(end - start).map(|r| {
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
        TableRow::new(vec![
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
        ])
    });

    let header = TableRow::new(
        ["time", "dir", "process", "destination", "proto", "verdict"]
            .into_iter()
            .map(|h| Cell::from(Span::styled(h, Style::default().fg(Color::DarkGray)))),
    );
    let title = if app.follow {
        " Feed — live  [space] pause · [↑↓] scroll "
    } else {
        " Feed — PAUSED  [space] resume · [End] latest "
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
            .border_style(Style::default().fg(Color::Cyan))
            .title(Span::styled(title, Style::default().fg(Color::Cyan).bold())),
    )
    .column_spacing(1);
    f.render_widget(table, feed_area);

    // ---- keybar ----
    let mut kspans: Vec<Span> = Vec::new();
    for (k, d) in [
        ("q", "quit"),
        ("space", "pause"),
        ("↑↓", "scroll"),
        ("End", "latest"),
    ] {
        kspans.push(Span::styled(k, Style::default().fg(Color::Gray).bold()));
        kspans.push(Span::styled(
            format!(" {d}    "),
            Style::default().fg(Color::DarkGray),
        ));
    }
    kspans.push(Span::styled(
        "phase 1: read-only feed",
        Style::default().fg(Color::DarkGray).italic(),
    ));
    f.render_widget(Paragraph::new(Line::from(kspans)), chunks[2]);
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
    let (tx, mut rx) = mpsc::channel::<Msg>(1024);

    tokio::spawn(stream_task(uds, tx.clone()));

    // Blocking key reader on its own thread → the channel.
    {
        let itx = tx.clone();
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
        let ttx = tx.clone();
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

    let mut app = App::new();
    let page = 10usize;
    terminal.draw(|f| ui(f, &app))?;
    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Event(ev) => app.push(&ev),
            Msg::Connected(b) => app.connected = b,
            Msg::Input(k) => app.key(k, page),
            Msg::Tick => {}
        }
        if app.quit {
            break;
        }
        terminal.draw(|f| ui(f, &app))?;
    }

    restore_terminal();
    Ok(())
}
