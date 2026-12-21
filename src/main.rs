mod model;
mod parser;
mod runner;
mod state;
mod ui;

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::process::Command as StdCommand;
use std::time::{Duration, Instant};

use chrono::Local;
use clap::Parser;
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    EventStream, KeyCode, KeyModifiers, MouseButton, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::model::{
    build_result_markdown, normalize_target, HistoryRecord, LogEntry, LogLevel, SessionState,
    StageId, StepStatus,
};
use crate::runner::{
    check_tailscale_is_up, restore_tailscale_up, run_stage, RunnerContext, RunnerEvent,
};
use crate::state::{
    clear_all_history, default_scan_dir_for, delete_history_record, load_history_records,
    load_session, save_history_record, save_session,
};
use crate::ui::{
    contains, render, results_available, ModalKind, ScreenMode, UiHitboxes, UiState, ViewTier,
};

const SETUP_SCRIPT: &str = include_str!("../scripts/setup.sh");

#[derive(Debug, Parser)]
#[command(name = "0xarr", about = "TUI for the Tor-routed AWS lab pentest workflow")]
struct Cli {
    /// Target ALB DNS name or IP
    #[arg(long)]
    target: Option<String>,

    /// Resume the previous ~/.0xarray/session.json run
    #[arg(long)]
    resume: bool,

    /// Install all required tools and apply setup + isolation rules
    #[arg(long)]
    setup: bool,

    /// Enable aggressive burst/load tests (api-attack-simulator, ratelimit-tester)
    #[arg(long)]
    aggressive_tests: bool,

    /// Enable deeper CORS exploitability testing (cors-project)
    #[arg(long)]
    deep_cors: bool,
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), DisableMouseCapture, DisableBracketedPaste);
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

#[derive(Debug, Clone)]
struct InputField {
    value: String,
    cursor: usize,
}

impl InputField {
    fn new(value: String) -> Self {
        let cursor = value.len();
        Self { value, cursor }
    }

    fn set(&mut self, value: String) {
        self.cursor = value.len();
        self.value = value;
    }

    fn move_start(&mut self) {
        self.cursor = 0;
    }

    fn move_end(&mut self) {
        self.cursor = self.value.len();
    }

    fn move_left(&mut self) {
        if self.cursor > 0 {
            if let Some((idx, _)) = self.value[..self.cursor].char_indices().next_back() {
                self.cursor = idx;
            }
        }
    }

    fn move_right(&mut self) {
        if self.cursor < self.value.len() {
            if let Some(ch) = self.value[self.cursor..].chars().next() {
                self.cursor += ch.len_utf8();
            }
        }
    }

    fn insert_char(&mut self, c: char) {
        self.value.insert(self.cursor, c);
        self.cursor += c.len_utf8();
    }

    fn insert_str(&mut self, s: &str) {
        self.value.insert_str(self.cursor, s);
        self.cursor += s.len();
    }

    fn backspace(&mut self) {
        if self.cursor > 0 {
            if let Some((idx, _)) = self.value[..self.cursor].char_indices().next_back() {
                self.value.remove(idx);
                self.cursor = idx;
            }
        }
    }

    fn delete(&mut self) {
        if self.cursor < self.value.len() {
            self.value.remove(self.cursor);
        }
    }

    fn kill_to_end(&mut self) {
        self.value.truncate(self.cursor);
    }

    fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let cli = Cli::parse();

    if cli.setup {
        let status = StdCommand::new("bash").arg("-c").arg(SETUP_SCRIPT).status()?;
        std::process::exit(status.code().unwrap_or(0));
    }

    let run_stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();

    let (mut session, mut screen, target_input, scan_dir_input) = if cli.resume {
        if let Some(mut loaded) = load_session() {
            let (scheme, host) = normalize_target(&loaded.target);
            loaded.scheme = scheme;
            loaded.target = host.clone();
            loaded.aggressive_tests |= cli.aggressive_tests;
            loaded.deep_cors |= cli.deep_cors;
            let dir = loaded.scan_dir.clone();
            (loaded, ScreenMode::Dashboard, host, dir)
        } else {
            let prefill = cli
                .target
                .clone()
                .or_else(|| std::env::var("TARGET").ok())
                .unwrap_or_default();
            let (_, host) = normalize_target(&prefill);
            let dir = default_scan_dir_for(&host, &run_stamp);
            let mut s = SessionState::new(prefill.clone(), dir.clone());
            s.aggressive_tests = cli.aggressive_tests;
            s.deep_cors = cli.deep_cors;
            (s, ScreenMode::TargetInput, prefill, dir)
        }
    } else if let Some(t) = cli.target {
        let (_, host) = normalize_target(&t);
        let dir = default_scan_dir_for(&host, &run_stamp);
        let mut s = SessionState::new(t.clone(), dir.clone());
        s.aggressive_tests = cli.aggressive_tests;
        s.deep_cors = cli.deep_cors;
        (s, ScreenMode::Dashboard, t, dir)
    } else {
        let prefill = std::env::var("TARGET")
            .ok()
            .or_else(|| load_session().map(|s| s.base_url()))
            .unwrap_or_default();
        let (_, host) = normalize_target(&prefill);
        let dir = default_scan_dir_for(&host, &run_stamp);
        let mut s = SessionState::new(prefill.clone(), dir.clone());
        s.aggressive_tests = cli.aggressive_tests;
        s.deep_cors = cli.deep_cors;
        (s, ScreenMode::TargetInput, prefill, dir)
    };

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(
        stdout,
        EnterAlternateScreen,
        EnableBracketedPaste,
        EnableMouseCapture
    )?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut target_field = InputField::new(target_input);
    let mut scan_dir_field = InputField::new(scan_dir_input);

    let (tx, mut rx) = mpsc::unbounded_channel::<RunnerEvent>();
    let mut logs: Vec<LogEntry> = Vec::new();
    let mut viewed_stage = session.current_stage;
    let mut show_results = false;
    let mut modal = ModalKind::None;
    let mut input_focus: usize = 0;
    let mut custom_dir_edited = false;
    let mut tailscale_tx: Option<oneshot::Sender<bool>> = None;
    let mut sudo_tx: Option<oneshot::Sender<Option<String>>> = None;
    let mut sudo_input = String::new();
    let mut sudo_cached: Option<String> = None;
    let mut save_path_input = format!("{}/result.md", session.scan_dir);
    let mut results_scroll: usize = 0;
    let mut save_notice: Option<String> = None;
    let mut scroll_offset: usize = 0;
    let mut auto_scroll = true;
    let mut spinner_frame: usize = 0;
    let mut verify_cursor: usize = 0;
    let mut stage_running = false;
    let mut view_tier = ViewTier::Visual;
    let mut splash_frame: usize = 0;
    let post_splash_screen = screen;
    if screen == ScreenMode::TargetInput {
        screen = ScreenMode::Splash;
    }
    let mut step_completed_frames: HashMap<(StageId, usize), usize> = HashMap::new();
    let mut stage_completed_frames: HashMap<StageId, usize> = HashMap::new();
    let mut active_task: Option<JoinHandle<()>> = None;
    let mut quit_after_cleanup = false;
    let mut pending_tailscale_restore = false;
    let mut last_ctrl_c: Option<Instant> = None;
    let mut hitboxes = UiHitboxes::default();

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
            active_task = Some(spawn_stage(&session, start_stage, tx.clone(), sudo_cached.clone()));
        }
    }

    let mut events = EventStream::new();
    let mut spinner_tick = tokio::time::interval(Duration::from_millis(80));
    let mut sec_tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        terminal.draw(|f| {
            let ui = UiState {
                screen,
                modal,
                session: &session,
                viewed_stage,
                show_results,
                logs: &logs,
                scroll_offset,
                auto_scroll,
                spinner_frame,
                target_input: &target_field.value,
                target_cursor: target_field.cursor,
                scan_dir_input: &scan_dir_field.value,
                scan_dir_cursor: scan_dir_field.cursor,
                input_focus,
                sudo_input: &sudo_input,
                save_path_input: &save_path_input,
                results_scroll,
                save_notice: save_notice.as_deref(),
                verify_cursor,
                stage_running,
                view_tier,
                splash_frame,
                step_completed_frames: &step_completed_frames,
                stage_completed_frames: &stage_completed_frames,
                read_only_history,
                history_records: &history_records,
                history_cursor,
            };
            hitboxes = render(f, &ui);
        })?;

        tokio::select! {
            _ = spinner_tick.tick() => {
                spinner_frame = spinner_frame.wrapping_add(1);
                if screen == ScreenMode::Splash {
                    splash_frame += 1;
                    if splash_frame >= 10 {
                        screen = post_splash_screen;
                    }
                }
            }
            _ = sec_tick.tick() => {
                if screen == ScreenMode::Dashboard && !read_only_history {
                    session.elapsed_secs += 1;
                }
            }
            Some(ev) = rx.recv() => {
                let mut should_quit = false;
                if read_only_history {
                    if let Some((ref mut live_sess, ref mut live_logs, _)) = live_backup {
                        should_quit = apply_runner_event(
                            live_sess,
                            live_logs,
                            ev,
                            &mut tailscale_tx,
                            &mut sudo_tx,
                            &mut sudo_input,
                            &mut modal,
                            &mut stage_running,
                            &mut active_task,
                            &mut viewed_stage,
                            &mut show_results,
                            &mut auto_scroll,
                            &mut results_scroll,
                            &mut save_notice,
                            &tx,
                            &sudo_cached,
                            false,
                            quit_after_cleanup,
                            spinner_frame,
                            &mut step_completed_frames,
                            &mut stage_completed_frames,
                        );
                    }
                } else {
                    should_quit = apply_runner_event(
                        &mut session,
                        &mut logs,
                        ev,
                        &mut tailscale_tx,
                        &mut sudo_tx,
                        &mut sudo_input,
                        &mut modal,
                        &mut stage_running,
                        &mut active_task,
                        &mut viewed_stage,
                        &mut show_results,
                        &mut auto_scroll,
                        &mut results_scroll,
                        &mut save_notice,
                        &tx,
                        &sudo_cached,
                        true,
                        quit_after_cleanup,
                        spinner_frame,
                        &mut step_completed_frames,
                        &mut stage_completed_frames,
                    );
                }
                if should_quit {
                    if !check_tailscale_is_up().await {
                        modal = ModalKind::TailscaleRestoreConfirm;
                    } else {
                        break;
                    }
                }
            }
            Some(Ok(ev)) = events.next() => {
                match ev {
                    Event::Paste(pasted) => {
                        let clean: String = pasted.chars().filter(|c| !c.is_control()).collect();
                        if screen == ScreenMode::TargetInput && modal == ModalKind::None {
                            if input_focus == 0 {
                                target_field.insert_str(clean.trim());
                                if !custom_dir_edited {
                                    let (_, host) = normalize_target(&target_field.value);
                                    scan_dir_field.set(default_scan_dir_for(&host, &run_stamp));
                                }
                            } else {
                                custom_dir_edited = true;
                                scan_dir_field.insert_str(clean.trim());
                            }
                        } else if modal == ModalKind::SavePathPrompt {
                            save_path_input.push_str(clean.trim());
                        }
                    }
                    Event::Mouse(m) => {
                        match m.kind {
                            MouseEventKind::ScrollUp => {
                                if modal == ModalKind::HistoryOverlay {
                                    history_cursor = history_cursor.saturating_sub(1);
                                } else if show_results {
                                    results_scroll = results_scroll.saturating_sub(2);
                                } else if screen == ScreenMode::Dashboard {
                                    auto_scroll = false;
                                    let total = logs.iter().filter(|l| l.stage == viewed_stage).count();
                                    scroll_offset = scroll_offset.min(total).saturating_sub(2);
                                }
                            }
                            MouseEventKind::ScrollDown => {
                                if modal == ModalKind::HistoryOverlay {
                                    if history_cursor + 1 < history_records.len() {
                                        history_cursor += 1;
                                    }
                                } else if show_results {
                                    results_scroll = results_scroll.saturating_add(2);
                                } else if screen == ScreenMode::Dashboard {
                                    auto_scroll = false;
                                    scroll_offset = scroll_offset.saturating_add(2);
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left) => {
                                let (col, row) = (m.column, m.row);
                                if modal == ModalKind::HistoryOverlay {
                                    for &(idx, rect) in &hitboxes.history_rows {
                                        if contains(Some(rect), col, row) {
                                            if history_cursor == idx {
                                                if let Some(rec) = history_records.get(idx).cloned() {
                                                    if !read_only_history {
                                                        live_backup = Some((session.clone(), logs.clone(), viewed_stage));
                                                    }
                                                    session = rec.session;
                                                    logs = rec.logs;
                                                    viewed_stage = session.current_stage;
                                                    read_only_history = true;
                                                    show_results = false;
                                                    screen = ScreenMode::Dashboard;
                                                    modal = ModalKind::None;
                                                    auto_scroll = true;
                                                }
                                            } else {
                                                history_cursor = idx;
                                            }
                                            break;
                                        }
                                    }
                                } else if screen == ScreenMode::TargetInput {
                                    if contains(hitboxes.target_field, col, row) {
                                        input_focus = 0;
                                    } else if contains(hitboxes.scan_dir_field, col, row) {
                                        input_focus = 1;
                                    } else if contains(hitboxes.btn_history, col, row) {
                                        history_records = load_history_records();
                                        history_cursor = 0;
                                        modal = ModalKind::HistoryOverlay;
                                    } else if contains(hitboxes.btn_quit, col, row) {
                                        break;
                                    } else if contains(hitboxes.btn_start, col, row) {
                                        let trimmed = target_field.value.trim().to_string();
                                        let dir_trimmed = scan_dir_field.value.trim().to_string();
                                        if !trimmed.is_empty() && !dir_trimmed.is_empty() {
                                            let agg = session.aggressive_tests;
                                            let dcors = session.deep_cors;
                                            session = SessionState::new(trimmed, dir_trimmed);
                                            session.aggressive_tests = agg;
                                            session.deep_cors = dcors;
                                            save_path_input = format!("{}/result.md", session.scan_dir);
                                            logs.clear();
                                            screen = ScreenMode::Dashboard;
                                            viewed_stage = StageId::PreFlight;
                                            session.current_stage = StageId::PreFlight;
                                            stage_running = true;
                                            let _ = save_session(&session);
                                            active_task = Some(spawn_stage(&session, StageId::PreFlight, tx.clone(), sudo_cached.clone()));
                                        }
                                    }
                                } else if modal == ModalKind::None {
                                    for &(st_id, rect) in &hitboxes.sidebar_stages {
                                        if contains(Some(rect), col, row) {
                                            viewed_stage = st_id;
                                            show_results = false;
                                            auto_scroll = true;
                                            break;
                                        }
                                    }
                                    if viewed_stage == StageId::ServerSideVerification && !read_only_history {
                                        for &(idx, rect) in &hitboxes.verify_items {
                                            if contains(Some(rect), col, row) {
                                                verify_cursor = idx;
                                                if let Some(item) = session.verification_items.get_mut(idx) {
                                                    item.checked = !item.checked;
                                                    let _ = save_session(&session);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Event::Key(key) => {
                        if screen == ScreenMode::Splash {
                            screen = post_splash_screen;
                            continue;
                        }
                        stage_completed_frames.retain(|_, &mut done_at| spinner_frame.saturating_sub(done_at) >= 8);

                        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('l') {
                            let _ = terminal.clear();
                            continue;
                        }

                        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                            if last_ctrl_c.is_some_and(|t| t.elapsed() <= Duration::from_secs(1)) {
                                let warn_msg = "Force-exiting on double Ctrl+C: Tailscale may still be DOWN -- check `tailscale status` manually.";
                                logs.push(LogEntry {
                                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                                    stage: session.current_stage,
                                    level: LogLevel::Warn,
                                    message: warn_msg.into(),
                                });
                                let _ = save_session(&session);
                                eprintln!("\nWARNING: {warn_msg}");
                                break;
                            }
                            last_ctrl_c = Some(Instant::now());

                            if modal == ModalKind::TailscaleRestoreConfirm {
                                // Mandatory prompt: single Ctrl+C does not bypass; press Ctrl+C twice within 1s to force-exit.
                                continue;
                            }
                            if screen == ScreenMode::TargetInput || read_only_history {
                                if !check_tailscale_is_up().await {
                                    modal = ModalKind::TailscaleRestoreConfirm;
                                    continue;
                                }
                                break;
                            }
                            if modal == ModalKind::QuitCleanupConfirm {
                                if !check_tailscale_is_up().await {
                                    modal = ModalKind::TailscaleRestoreConfirm;
                                    continue;
                                }
                                break;
                            }
                            modal = ModalKind::QuitCleanupConfirm;
                            continue;
                        }

                        if modal == ModalKind::HistoryDeleteConfirm {
                            match key.code {
                                KeyCode::Char('y') | KeyCode::Char('Y') => {
                                    if let Some(rec) = history_records.get(history_cursor) {
                                        if let Some(ref path) = rec.file_path {
                                            let _ = delete_history_record(path);
                                        }
                                    }
                                    history_records = load_history_records();
                                    if history_cursor >= history_records.len() {
                                        history_cursor = history_records.len().saturating_sub(1);
                                    }
                                    modal = ModalKind::HistoryOverlay;
                                }
                                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                                    modal = ModalKind::HistoryOverlay;
                                }
                                _ => {}
                            }
                            continue;
                        }

                        if modal == ModalKind::HistoryClearConfirm {
                            match key.code {
                                KeyCode::Char('y') | KeyCode::Char('Y') => {
                                    let _ = clear_all_history();
                                    history_records = load_history_records();
                                    history_cursor = 0;
                                    modal = ModalKind::HistoryOverlay;
                                }
                                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                                    modal = ModalKind::HistoryOverlay;
                                }
                                _ => {}
                            }
                            continue;
                        }

                        if modal == ModalKind::HistoryOverlay {
                            match key.code {
                                KeyCode::Esc => {
                                    modal = ModalKind::None;
                                }
                                KeyCode::Char('h') if key.modifiers.contains(KeyModifiers::CONTROL) => {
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
                                KeyCode::Char('d') | KeyCode::Delete if !history_records.is_empty() => {
                                    modal = ModalKind::HistoryDeleteConfirm;
                                }
                                KeyCode::Char('D') if !history_records.is_empty() => {
                                    modal = ModalKind::HistoryClearConfirm;
                                }
                                KeyCode::Enter => {
                                    if let Some(rec) = history_records.get(history_cursor).cloned() {
                                        if !read_only_history {
                                            live_backup = Some((session.clone(), logs.clone(), viewed_stage));
                                        }
                                        session = rec.session;
                                        logs = rec.logs;
                                        viewed_stage = if StageId::SIDEBAR.contains(&session.current_stage) {
                                            session.current_stage
                                        } else {
                                            StageId::ManualTests
                                        };
                                        read_only_history = true;
                                        show_results = false;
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
                            let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                            let alt = key.modifiers.contains(KeyModifiers::ALT);
                            let sync_scan_dir = |target_val: &str, custom_edited: bool, dir_field: &mut InputField| {
                                if !custom_edited {
                                    let (_, host) = normalize_target(target_val);
                                    dir_field.set(default_scan_dir_for(&host, &run_stamp));
                                }
                            };
                            match key.code {
                                KeyCode::Tab | KeyCode::Down | KeyCode::Up => {
                                    input_focus = if input_focus == 0 { 1 } else { 0 };
                                }
                                KeyCode::Enter => {
                                    if input_focus == 0 {
                                        if !target_field.value.trim().is_empty() {
                                            input_focus = 1;
                                        }
                                    } else {
                                        let trimmed = target_field.value.trim().to_string();
                                        let dir_trimmed = scan_dir_field.value.trim().to_string();
                                        if !trimmed.is_empty() && !dir_trimmed.is_empty() {
                                            let agg = session.aggressive_tests;
                                            let dcors = session.deep_cors;
                                            session = SessionState::new(trimmed, dir_trimmed);
                                            session.aggressive_tests = agg;
                                            session.deep_cors = dcors;
                                            save_path_input = format!("{}/result.md", session.scan_dir);
                                            logs.clear();
                                            screen = ScreenMode::Dashboard;
                                            viewed_stage = StageId::PreFlight;
                                            session.current_stage = StageId::PreFlight;
                                            stage_running = true;
                                            let _ = save_session(&session);
                                            active_task = Some(spawn_stage(&session, StageId::PreFlight, tx.clone(), sudo_cached.clone()));
                                        }
                                    }
                                }
                                KeyCode::Char('a') if ctrl => {
                                    if input_focus == 0 {
                                        target_field.move_start();
                                    } else {
                                        scan_dir_field.move_start();
                                    }
                                }
                                KeyCode::Char('e') if ctrl => {
                                    if input_focus == 0 {
                                        target_field.move_end();
                                    } else {
                                        scan_dir_field.move_end();
                                    }
                                }
                                KeyCode::Char('k') if ctrl => {
                                    if input_focus == 0 {
                                        target_field.kill_to_end();
                                        sync_scan_dir(&target_field.value, custom_dir_edited, &mut scan_dir_field);
                                    } else {
                                        custom_dir_edited = true;
                                        scan_dir_field.kill_to_end();
                                    }
                                }
                                KeyCode::Char('u') if ctrl => {
                                    if input_focus == 0 {
                                        target_field.clear();
                                        sync_scan_dir(&target_field.value, custom_dir_edited, &mut scan_dir_field);
                                    } else {
                                        custom_dir_edited = true;
                                        scan_dir_field.clear();
                                    }
                                }
                                KeyCode::Char('h') if ctrl => {
                                    history_records = load_history_records();
                                    history_cursor = 0;
                                    modal = ModalKind::HistoryOverlay;
                                }
                                KeyCode::Char('q') if ctrl => break,
                                KeyCode::Left => {
                                    if input_focus == 0 {
                                        target_field.move_left();
                                    } else {
                                        scan_dir_field.move_left();
                                    }
                                }
                                KeyCode::Right => {
                                    if input_focus == 0 {
                                        target_field.move_right();
                                    } else {
                                        scan_dir_field.move_right();
                                    }
                                }
                                KeyCode::Home => {
                                    if input_focus == 0 {
                                        target_field.move_start();
                                    } else {
                                        scan_dir_field.move_start();
                                    }
                                }
                                KeyCode::End => {
                                    if input_focus == 0 {
                                        target_field.move_end();
                                    } else {
                                        scan_dir_field.move_end();
                                    }
                                }
                                KeyCode::Backspace => {
                                    if input_focus == 0 {
                                        target_field.backspace();
                                        sync_scan_dir(&target_field.value, custom_dir_edited, &mut scan_dir_field);
                                    } else {
                                        custom_dir_edited = true;
                                        scan_dir_field.backspace();
                                    }
                                }
                                KeyCode::Delete => {
                                    if input_focus == 0 {
                                        target_field.delete();
                                        sync_scan_dir(&target_field.value, custom_dir_edited, &mut scan_dir_field);
                                    } else {
                                        custom_dir_edited = true;
                                        scan_dir_field.delete();
                                    }
                                }
                                KeyCode::Esc => break,
                                KeyCode::Char(c) if !ctrl && !alt => {
                                    if input_focus == 0 {
                                        target_field.insert_char(c);
                                        sync_scan_dir(&target_field.value, custom_dir_edited, &mut scan_dir_field);
                                    } else {
                                        custom_dir_edited = true;
                                        scan_dir_field.insert_char(c);
                                    }
                                }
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
                                        if pending_tailscale_restore {
                                            let _ = restore_tailscale_up(Some(&pw)).await;
                                            break;
                                        }
                                        if let Some(reply) = sudo_tx.take() {
                                            let _ = reply.send(Some(pw));
                                        }
                                        modal = ModalKind::None;
                                    }
                                    KeyCode::Esc => {
                                        sudo_input.clear();
                                        if pending_tailscale_restore {
                                            pending_tailscale_restore = false;
                                            modal = ModalKind::TailscaleRestoreConfirm;
                                            continue;
                                        }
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
                                        show_results = false;
                                        viewed_stage = StageId::Cleanup;
                                        stage_running = true;
                                        active_task = Some(spawn_stage(&session, StageId::Cleanup, tx.clone(), sudo_cached.clone()));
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
                            ModalKind::QuitCleanupConfirm => {
                                match key.code {
                                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                                        if let Some(handle) = active_task.take() {
                                            handle.abort();
                                        }
                                        modal = ModalKind::None;
                                        show_results = false;
                                        session.current_stage = StageId::Cleanup;
                                        viewed_stage = StageId::Cleanup;
                                        stage_running = true;
                                        quit_after_cleanup = true;
                                        active_task = Some(spawn_stage(&session, StageId::Cleanup, tx.clone(), sudo_cached.clone()));
                                    }
                                    KeyCode::Char('n') | KeyCode::Char('N') => {
                                        if let Some(handle) = active_task.take() {
                                            handle.abort();
                                        }
                                        let _ = save_session(&session);
                                        let _ = save_history_record(&session, &logs);
                                        if !check_tailscale_is_up().await {
                                            modal = ModalKind::TailscaleRestoreConfirm;
                                            continue;
                                        }
                                        break;
                                    }
                                    KeyCode::Esc => {
                                        modal = ModalKind::None;
                                    }
                                    _ => {}
                                }
                                continue;
                            }
                            ModalKind::TailscaleRestoreConfirm => {
                                match key.code {
                                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                                        match restore_tailscale_up(sudo_cached.as_deref()).await {
                                            Ok(()) => break,
                                            Err(_) => {
                                                pending_tailscale_restore = true;
                                                sudo_input.clear();
                                                modal = ModalKind::SudoPrompt;
                                            }
                                        }
                                    }
                                    KeyCode::Char('n') | KeyCode::Char('N') => {
                                        break;
                                    }
                                    _ => {}
                                }
                                continue;
                            }
                            ModalKind::SavePathPrompt => {
                                match key.code {
                                    KeyCode::Enter => {
                                        let path = PathBuf::from(save_path_input.trim());
                                        if let Some(parent) = path.parent() {
                                            let _ = std::fs::create_dir_all(parent);
                                        }
                                        let md = build_result_markdown(&session);
                                        match std::fs::write(&path, md) {
                                            Ok(()) => {
                                                save_notice = Some(format!("Saved report to {}", path.display()));
                                            }
                                            Err(e) => {
                                                save_notice = Some(format!("Save failed: {e}"));
                                            }
                                        }
                                        modal = ModalKind::None;
                                    }
                                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                                        save_path_input.clear();
                                    }
                                    KeyCode::Esc => {
                                        modal = ModalKind::None;
                                    }
                                    KeyCode::Backspace => { save_path_input.pop(); }
                                    KeyCode::Char(c) => { save_path_input.push(c); }
                                    _ => {}
                                }
                                continue;
                            }
                            ModalKind::HistoryOverlay
                            | ModalKind::HistoryDeleteConfirm
                            | ModalKind::HistoryClearConfirm
                            | ModalKind::None => {}
                        }

                        if show_results {
                            match key.code {
                                KeyCode::Tab | KeyCode::Char('r') | KeyCode::Esc => {
                                    show_results = false;
                                }
                                KeyCode::Char('y') | KeyCode::Char('Y') => {
                                    let path = PathBuf::from(&session.scan_dir).join("result.md");
                                    if let Some(parent) = path.parent() {
                                        let _ = std::fs::create_dir_all(parent);
                                    }
                                    let md = build_result_markdown(&session);
                                    match std::fs::write(&path, md) {
                                        Ok(()) => {
                                            save_notice = Some(format!("Saved report to {}", path.display()));
                                        }
                                        Err(e) => {
                                            save_notice = Some(format!("Save failed: {e}"));
                                        }
                                    }
                                }
                                KeyCode::Char('p') | KeyCode::Char('P') => {
                                    save_path_input = format!("{}/result.md", session.scan_dir);
                                    modal = ModalKind::SavePathPrompt;
                                }
                                KeyCode::Char('j') | KeyCode::Down => {
                                    results_scroll = results_scroll.saturating_add(1);
                                }
                                KeyCode::Char('k') | KeyCode::Up => {
                                    results_scroll = results_scroll.saturating_sub(1);
                                }
                                KeyCode::Char('q') => {
                                    if read_only_history {
                                        break;
                                    }
                                    modal = ModalKind::QuitCleanupConfirm;
                                }
                                _ => {}
                            }
                            continue;
                        }

                        match key.code {
                            KeyCode::Char('q') => {
                                if read_only_history {
                                    break;
                                }
                                modal = ModalKind::QuitCleanupConfirm;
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
                            KeyCode::Char('v') => {
                                view_tier = view_tier.next_cycle();
                                auto_scroll = true;
                            }
                            KeyCode::Char('d') => {
                                view_tier = view_tier.toggle_debug();
                                auto_scroll = true;
                            }
                            KeyCode::Tab | KeyCode::Char('r') => {
                                let can_open = results_available(&UiState {
                                    screen,
                                    modal,
                                    session: &session,
                                    viewed_stage,
                                    show_results,
                                    logs: &logs,
                                    scroll_offset,
                                    auto_scroll,
                                    spinner_frame,
                                    target_input: &target_field.value,
                                    target_cursor: target_field.cursor,
                                    scan_dir_input: &scan_dir_field.value,
                                    scan_dir_cursor: scan_dir_field.cursor,
                                    input_focus,
                                    sudo_input: &sudo_input,
                                    save_path_input: &save_path_input,
                                    results_scroll,
                                    save_notice: save_notice.as_deref(),
                                    verify_cursor,
                                    stage_running,
                                    view_tier,
                                    splash_frame,
                                    step_completed_frames: &step_completed_frames,
                                    stage_completed_frames: &stage_completed_frames,
                                    read_only_history,
                                    history_records: &history_records,
                                    history_cursor,
                                });
                                if can_open {
                                    results_scroll = 0;
                                    show_results = !show_results;
                                }
                            }
                            KeyCode::Char(c) if ('1'..='5').contains(&c) => {
                                let idx = (c as usize) - ('1' as usize);
                                viewed_stage = StageId::SIDEBAR[idx];
                                show_results = false;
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
                                        active_task = Some(spawn_stage(&session, next_st, tx.clone(), sudo_cached.clone()));
                                    }
                                }
                            }
                            _ => {}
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
    active_task: &mut Option<JoinHandle<()>>,
    viewed_stage: &mut StageId,
    show_results: &mut bool,
    auto_scroll: &mut bool,
    results_scroll: &mut usize,
    save_notice: &mut Option<String>,
    tx: &mpsc::UnboundedSender<RunnerEvent>,
    sudo_cached: &Option<String>,
    is_foreground: bool,
    quit_after_cleanup: bool,
    spinner_frame: usize,
    step_completed_frames: &mut HashMap<(StageId, usize), usize>,
    stage_completed_frames: &mut HashMap<StageId, usize>,
) -> bool {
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
            if status == StepStatus::Done {
                step_completed_frames.insert((stage, step_idx), spinner_frame);
            }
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
        RunnerEvent::HideTailscaleStep => {
            session.remove_step(StageId::PreFlight, "tailscale");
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
        RunnerEvent::ReconSummary(summary) => {
            session.recon_summary = summary;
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
        RunnerEvent::EndpointNotes(notes) => {
            session.endpoint_notes = notes;
            let _ = save_session(session);
        }
        RunnerEvent::NucleiResults(findings) => {
            session.nuclei_findings = findings;
            let _ = save_session(session);
        }
        RunnerEvent::VulnNotes(notes) => {
            session.vuln_notes = notes;
            let _ = save_session(session);
        }
        RunnerEvent::ManualFindings(notes) => {
            session.manual_findings = notes;
            let _ = save_session(session);
        }
        RunnerEvent::RequestTailscalePrompt(reply) => {
            *tailscale_tx = Some(reply);
            if is_foreground {
                *modal = ModalKind::TailscalePrompt;
            }
        }
        RunnerEvent::RequestSudoPassword(reply) => {
            *sudo_tx = Some(reply);
            sudo_input.clear();
            if is_foreground {
                *modal = ModalKind::SudoPrompt;
            }
        }
        RunnerEvent::StageFinished(done_stage) => {
            *stage_running = false;
            *active_task = None;
            stage_completed_frames.insert(done_stage, spinner_frame);
            let _ = save_session(session);
            let _ = save_history_record(session, logs);

            if done_stage == StageId::Cleanup && quit_after_cleanup {
                return true;
            }

            if matches!(
                done_stage,
                StageId::PreFlight
                    | StageId::Recon
                    | StageId::EndpointDiscovery
                    | StageId::VulnScanning
            ) {
                if let Some(next_st) = done_stage.next() {
                    session.current_stage = next_st;
                    if is_foreground {
                        *viewed_stage = next_st;
                        *auto_scroll = true;
                    }
                    *stage_running = true;
                    let _ = save_session(session);
                    *active_task = Some(spawn_stage(session, next_st, tx.clone(), sudo_cached.clone()));
                }
            } else if done_stage == StageId::ManualTests {
                let path = PathBuf::from(&session.scan_dir).join("result.md");
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let md = build_result_markdown(session);
                let notice = match std::fs::write(&path, md) {
                    Ok(()) => Some(format!("Auto-saved report to {}", path.display())),
                    Err(e) => Some(format!("Auto-save failed: {e}")),
                };
                if is_foreground {
                    *results_scroll = 0;
                    *save_notice = notice;
                    *show_results = true;
                }
                let _ = save_session(session);
            }
        }
    }
    false
}

fn spawn_stage(
    session: &SessionState,
    stage: StageId,
    tx: mpsc::UnboundedSender<RunnerEvent>,
    sudo_password: Option<String>,
) -> JoinHandle<()> {
    let ctx = RunnerContext {
        scheme: session.scheme.clone(),
        target: session.target.clone(),
        scan_dir: session.scan_dir.clone(),
        tx,
        sudo_password,
        recon_summary: session.recon_summary.clone(),
        nuclei_findings: session.nuclei_findings.clone(),
        ffuf_endpoints: session.ffuf_endpoints.clone(),
        main_js_routes: session.main_js_routes.clone(),
        aggressive_tests: session.aggressive_tests,
        deep_cors: session.deep_cors,
    };
    tokio::spawn(async move {
        run_stage(ctx, stage).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_field_ctrl_a_and_ctrl_k_work() {
        let mut f = InputField::new("http://example.com/api".into());
        assert_eq!(f.cursor, 22);
        f.move_start();
        assert_eq!(f.cursor, 0);
        for _ in 0..7 {
            f.move_right();
        }
        assert_eq!(f.cursor, 7);
        f.kill_to_end();
        assert_eq!(f.value, "http://");
        assert_eq!(f.cursor, 7);
        f.insert_str("test.local");
        assert_eq!(f.value, "http://test.local");
        f.backspace();
        assert_eq!(f.value, "http://test.loca");
    }
}
