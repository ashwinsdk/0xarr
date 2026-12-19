mod model;
mod parser;
mod runner;
mod state;
mod ui;

use std::io;
use std::time::Duration;

use chrono::Local;
use clap::Parser;
use crossterm::event::{Event, EventStream, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::{mpsc, oneshot};

use crate::model::{
    normalize_target, HistoryRecord, LogEntry, LogLevel, SessionState, StageId, StepStatus,
};
use crate::runner::{run_stage, RunnerContext, RunnerEvent};
use crate::state::{
    default_scan_dir, load_history_records, load_session, save_history_record, save_session,
};
use crate::ui::{render, ModalKind, ScreenMode, UiState};

#[derive(Debug, Parser)]
#[command(name = "0xarr", about = "TUI for the Tor-routed AWS lab pentest workflow")]
struct Cli {
    /// Target ALB DNS name or IP
    #[arg(long)]
    target: Option<String>,

    /// Resume the previous ~/.0xarray/session.json run
    #[arg(long)]
    resume: bool,
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cli = Cli::parse();

    let (mut session, mut screen, mut target_input) = if cli.resume {
        if let Some(mut loaded) = load_session() {
            let (scheme, host) = normalize_target(&loaded.target);
            loaded.scheme = scheme;
            loaded.target = host.clone();
            (loaded, ScreenMode::Dashboard, host)
        } else {
            let prefill = cli
                .target
                .clone()
                .or_else(|| std::env::var("TARGET").ok())
                .unwrap_or_default();
            (
                SessionState::new(prefill.clone(), default_scan_dir()),
                ScreenMode::TargetInput,
                prefill,
            )
        }
    } else if let Some(t) = cli.target {
        (
            SessionState::new(t.clone(), default_scan_dir()),
            ScreenMode::Dashboard,
            t,
        )
    } else {
        let prefill = std::env::var("TARGET")
            .ok()
            .or_else(|| load_session().map(|s| s.base_url()))
            .unwrap_or_default();
        (
            SessionState::new(prefill.clone(), default_scan_dir()),
            ScreenMode::TargetInput,
            prefill,
        )
    };

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let (tx, mut rx) = mpsc::unbounded_channel::<RunnerEvent>();
    let mut logs: Vec<LogEntry> = Vec::new();
    let mut viewed_stage = session.current_stage;
    let mut modal = ModalKind::None;
    let mut tailscale_tx: Option<oneshot::Sender<bool>> = None;
    let mut sudo_tx: Option<oneshot::Sender<Option<String>>> = None;
    let mut sudo_input = String::new();
    let mut sudo_cached: Option<String> = None;
    let mut scroll_offset: usize = 0;
    let mut auto_scroll = true;
    let mut spinner_frame: usize = 0;
    let mut verify_cursor: usize = 0;
    let mut stage_running = false;

    let mut history_records: Vec<HistoryRecord> = load_history_records();
    let mut history_cursor: usize = 0;
    let mut read_only_history = false;
    let mut live_backup: Option<(SessionState, Vec<LogEntry>, StageId)> = None;

    if screen == ScreenMode::Dashboard {
        let start_stage = session.current_stage;
        if start_stage == StageId::Cleanup {
            modal = ModalKind::CleanupConfirm;
        } else if start_stage != StageId::ServerSideVerification {
            stage_running = true;
            spawn_stage(&session, start_stage, tx.clone(), sudo_cached.clone());
        }
    }

    let mut events = EventStream::new();
    let mut spinner_tick = tokio::time::interval(Duration::from_millis(120));
    let mut sec_tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        terminal.draw(|f| {
            let ui = UiState {
                screen,
                modal,
                session: &session,
                viewed_stage,
                logs: &logs,
                scroll_offset,
                auto_scroll,
                spinner_frame,
                target_input: &target_input,
                sudo_input: &sudo_input,
                verify_cursor,
                stage_running,
                read_only_history,
                history_records: &history_records,
                history_cursor,
            };
            render(f, &ui);
        })?;

        tokio::select! {
            _ = spinner_tick.tick() => {
                spinner_frame = spinner_frame.wrapping_add(1);
            }
            _ = sec_tick.tick() => {
                if screen == ScreenMode::Dashboard && !read_only_history {
                    session.elapsed_secs += 1;
                }
            }
            Some(ev) = rx.recv() => {
                if read_only_history {
                    if let Some((ref mut live_sess, ref mut live_logs, _)) = live_backup {
                        apply_runner_event(live_sess, live_logs, ev, &mut tailscale_tx, &mut sudo_tx, &mut sudo_input, &mut modal, &mut stage_running);
                    }
                } else {
                    apply_runner_event(&mut session, &mut logs, ev, &mut tailscale_tx, &mut sudo_tx, &mut sudo_input, &mut modal, &mut stage_running);
                }
            }
            Some(Ok(Event::Key(key))) = events.next() => {
                if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                    if !read_only_history {
                        let _ = save_session(&session);
                        let _ = save_history_record(&session, &logs);
                    }
                    break;
                }

                // History overlay handling works on both TargetInput and Dashboard
                if modal == ModalKind::HistoryOverlay {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('h') => {
                            modal = ModalKind::None;
                        }
                        KeyCode::Char('j') | KeyCode::Down => {
                            if history_cursor + 1 < history_records.len() {
                                history_cursor += 1;
                            }
                        }
                        KeyCode::Char('k') | KeyCode::Up => {
                            history_cursor = history_cursor.saturating_sub(1);
                        }
                        KeyCode::Enter => {
                            if let Some(rec) = history_records.get(history_cursor).cloned() {
                                if !read_only_history {
                                    live_backup = Some((session.clone(), logs.clone(), viewed_stage));
                                }
                                session = rec.session;
                                logs = rec.logs;
                                viewed_stage = session.current_stage;
                                read_only_history = true;
                                screen = ScreenMode::Dashboard;
                                modal = ModalKind::None;
                                auto_scroll = true;
                            }
                        }
                        _ => {}
                    }
                    continue;
                }

                if screen == ScreenMode::TargetInput {
                    match key.code {
                        KeyCode::Enter => {
                            let trimmed = target_input.trim().to_string();
                            if !trimmed.is_empty() {
                                session = SessionState::new(trimmed, default_scan_dir());
                                logs.clear();
                                screen = ScreenMode::Dashboard;
                                viewed_stage = StageId::PreFlight;
                                session.current_stage = StageId::PreFlight;
                                stage_running = true;
                                let _ = save_session(&session);
                                spawn_stage(&session, StageId::PreFlight, tx.clone(), sudo_cached.clone());
                            }
                        }
                        KeyCode::Char('h') => {
                            history_records = load_history_records();
                            history_cursor = 0;
                            modal = ModalKind::HistoryOverlay;
                        }
                        KeyCode::Backspace => { target_input.pop(); }
                        KeyCode::Esc => break,
                        KeyCode::Char(c) => { target_input.push(c); }
                        _ => {}
                    }
                    continue;
                }

                match modal {
                    ModalKind::TailscalePrompt => {
                        match key.code {
                            KeyCode::Char('y') | KeyCode::Char('Y') => {
                                if let Some(reply) = tailscale_tx.take() {
                                    let _ = reply.send(true);
                                }
                                modal = ModalKind::None;
                            }
                            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Enter | KeyCode::Esc => {
                                if let Some(reply) = tailscale_tx.take() {
                                    let _ = reply.send(false);
                                }
                                modal = ModalKind::None;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    ModalKind::SudoPrompt => {
                        match key.code {
                            KeyCode::Enter => {
                                let pw = sudo_input.clone();
                                sudo_cached = Some(pw.clone());
                                sudo_input.clear();
                                if let Some(reply) = sudo_tx.take() {
                                    let _ = reply.send(Some(pw));
                                }
                                modal = ModalKind::None;
                            }
                            KeyCode::Esc => {
                                sudo_input.clear();
                                if let Some(reply) = sudo_tx.take() {
                                    let _ = reply.send(None);
                                }
                                modal = ModalKind::None;
                            }
                            KeyCode::Backspace => { sudo_input.pop(); }
                            KeyCode::Char(c) => { sudo_input.push(c); }
                            _ => {}
                        }
                        continue;
                    }
                    ModalKind::CleanupConfirm => {
                        match key.code {
                            KeyCode::Char('y') | KeyCode::Char('Y') => {
                                modal = ModalKind::None;
                                stage_running = true;
                                spawn_stage(&session, StageId::Cleanup, tx.clone(), sudo_cached.clone());
                            }
                            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                                modal = ModalKind::None;
                                logs.push(LogEntry {
                                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                                    stage: StageId::Cleanup,
                                    level: LogLevel::Warn,
                                    message: "Cleanup cancelled by user.".into(),
                                });
                            }
                            _ => {}
                        }
                        continue;
                    }
                    ModalKind::ResultsOverlay => {
                        if matches!(key.code, KeyCode::Tab | KeyCode::Esc | KeyCode::Char('r') | KeyCode::Enter) {
                            modal = ModalKind::None;
                        }
                        continue;
                    }
                    ModalKind::HistoryOverlay | ModalKind::None => {}
                }

                // Dashboard keybindings
                match key.code {
                    KeyCode::Char('q') => {
                        if !read_only_history {
                            let _ = save_session(&session);
                            let _ = save_history_record(&session, &logs);
                        }
                        break;
                    }
                    KeyCode::Char('b') | KeyCode::Esc if read_only_history => {
                        if let Some((live_sess, live_logs, live_view)) = live_backup.take() {
                            session = live_sess;
                            logs = live_logs;
                            viewed_stage = live_view;
                            read_only_history = false;
                            if session.target.is_empty() {
                                screen = ScreenMode::TargetInput;
                            }
                        }
                    }
                    KeyCode::Char('h') => {
                        history_records = load_history_records();
                        history_cursor = 0;
                        modal = ModalKind::HistoryOverlay;
                    }
                    KeyCode::Tab | KeyCode::Char('r') => {
                        modal = ModalKind::ResultsOverlay;
                    }
                    KeyCode::Char(c) if ('1'..='7').contains(&c) => {
                        let idx = (c as usize) - ('1' as usize);
                        viewed_stage = StageId::ALL[idx];
                        auto_scroll = true;
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        if viewed_stage == StageId::ServerSideVerification {
                            if verify_cursor + 1 < session.verification_items.len() {
                                verify_cursor += 1;
                            }
                        } else {
                            auto_scroll = false;
                            scroll_offset = scroll_offset.saturating_add(1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        if viewed_stage == StageId::ServerSideVerification {
                            verify_cursor = verify_cursor.saturating_sub(1);
                        } else {
                            auto_scroll = false;
                            let total = logs.iter().filter(|l| l.stage == viewed_stage).count();
                            scroll_offset = scroll_offset.min(total).saturating_sub(1);
                        }
                    }
                    KeyCode::Char('G') => {
                        auto_scroll = true;
                    }
                    KeyCode::Char(' ') if viewed_stage == StageId::ServerSideVerification && !read_only_history => {
                        if let Some(item) = session.verification_items.get_mut(verify_cursor) {
                            item.checked = !item.checked;
                            let _ = save_session(&session);
                        }
                    }
                    KeyCode::Enter | KeyCode::Char('n') if !stage_running && !read_only_history => {
                        if viewed_stage == StageId::ServerSideVerification && key.code == KeyCode::Enter {
                            session.stage_mut(StageId::ServerSideVerification).status = StepStatus::Done;
                            if let Some(step) = session.stage_mut(StageId::ServerSideVerification).steps.get_mut(0) {
                                step.status = StepStatus::Done;
                            }
                        }
                        if let Some(next_st) = session.current_stage.next() {
                            session.current_stage = next_st;
                            viewed_stage = next_st;
                            auto_scroll = true;
                            let _ = save_session(&session);
                            if next_st == StageId::Cleanup {
                                modal = ModalKind::CleanupConfirm;
                            } else if next_st != StageId::ServerSideVerification {
                                stage_running = true;
                                spawn_stage(&session, next_st, tx.clone(), sudo_cached.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_runner_event(
    session: &mut SessionState,
    logs: &mut Vec<LogEntry>,
    ev: RunnerEvent,
    tailscale_tx: &mut Option<oneshot::Sender<bool>>,
    sudo_tx: &mut Option<oneshot::Sender<Option<String>>>,
    sudo_input: &mut String,
    modal: &mut ModalKind,
    stage_running: &mut bool,
) {
    match ev {
        RunnerEvent::Log(st, level, msg) => {
            let ts = Local::now().format("%H:%M:%S").to_string();
            logs.push(LogEntry {
                timestamp: ts,
                stage: st,
                level,
                message: msg,
            });
        }
        RunnerEvent::StepUpdate {
            stage,
            step_idx,
            status,
            detail,
        } => {
            if let Some(step) = session.stage_mut(stage).steps.get_mut(step_idx) {
                step.status = status;
                if detail.is_some() {
                    step.detail = detail;
                }
            }
            let _ = save_session(session);
        }
        RunnerEvent::StageStatus { stage, status } => {
            session.stage_mut(stage).status = status;
            let _ = save_session(session);
        }
        RunnerEvent::TailscaleUpdated(ts) => {
            session.tailscale = ts;
            let _ = save_session(session);
        }
        RunnerEvent::TorIpUpdated(ip) => {
            session.tor_exit_ip = Some(ip);
            let _ = save_session(session);
        }
        RunnerEvent::LanIsolatedUpdated(v) => {
            session.lan_isolated = Some(v);
            let _ = save_session(session);
        }
        RunnerEvent::SpaFallbackUpdated(len) => {
            session.spa_fallback_len = Some(len);
            let _ = save_session(session);
        }
        RunnerEvent::FfufResults(eps) => {
            session.ffuf_endpoints = eps;
            let _ = save_session(session);
        }
        RunnerEvent::MainJsRoutes(routes) => {
            session.main_js_routes = routes;
            let _ = save_session(session);
        }
        RunnerEvent::NucleiResults(findings) => {
            session.nuclei_findings = findings;
            let _ = save_session(session);
        }
        RunnerEvent::RequestTailscalePrompt(reply) => {
            *tailscale_tx = Some(reply);
            *modal = ModalKind::TailscalePrompt;
        }
        RunnerEvent::RequestSudoPassword(reply) => {
            *sudo_tx = Some(reply);
            sudo_input.clear();
            *modal = ModalKind::SudoPrompt;
        }
        RunnerEvent::StageFinished(done_stage) => {
            *stage_running = false;
            let _ = save_session(session);
            let _ = save_history_record(session, logs);
            if matches!(done_stage, StageId::EndpointDiscovery | StageId::VulnScanning) {
                *modal = ModalKind::ResultsOverlay;
            }
        }
    }
}

fn spawn_stage(
    session: &SessionState,
    stage: StageId,
    tx: mpsc::UnboundedSender<RunnerEvent>,
    sudo_password: Option<String>,
) {
    let ctx = RunnerContext {
        scheme: session.scheme.clone(),
        target: session.target.clone(),
        scan_dir: session.scan_dir.clone(),
        tx,
        sudo_password,
    };
    tokio::spawn(async move {
        run_stage(ctx, stage).await;
    });
}
