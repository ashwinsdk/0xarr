use std::collections::HashMap;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::model::{
    HistoryRecord, LogEntry, LogLevel, SessionState, StageId, StepStatus, TailscaleState,
    APP_VERSION, NMAP_PORTS,
};

pub const BG_MAIN: Color = Color::Rgb(9, 9, 9);
pub const BG_SURFACE: Color = Color::Rgb(23, 23, 23);
pub const BG_ELEVATED: Color = Color::Rgb(38, 38, 38);
pub const FG_PRIMARY: Color = Color::Rgb(230, 230, 230);
pub const FG_SECONDARY: Color = Color::Rgb(163, 163, 163);
pub const ACCENT_GREEN: Color = Color::Rgb(101, 229, 114);
pub const ACCENT_BLUE: Color = Color::Rgb(97, 139, 255);
pub const ACCENT_PURPLE: Color = Color::Rgb(189, 131, 255);
pub const ACCENT_CYAN: Color = Color::Rgb(99, 214, 229);
pub const ACCENT_AMBER: Color = Color::Rgb(231, 189, 114);
pub const ACCENT_RED: Color = Color::Rgb(255, 107, 107);

const ASCII_LOGO: [&str; 6] = [
    " ██████╗ ██╗  ██╗ █████╗ ██████╗ ██████╗ ",
    "██╔═████╗╚██╗██╔╝██╔══██╗██╔══██╗██╔══██╗",
    "██║██╔██║ ╚███╔╝ ███████║██████╔╝██████╔╝",
    "████╔╝██║ ██╔██╗ ██╔══██║██╔══██╗██╔══██╗",
    "╚██████╔╝██╔╝ ██╗██║  ██║██║  ██║██║  ██║",
    " ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenMode {
    Splash,
    TargetInput,
    Dashboard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewTier {
    Visual,
    CompactLog,
    RawLog,
}

impl ViewTier {
    pub fn next_cycle(self) -> Self {
        match self {
            ViewTier::Visual => ViewTier::CompactLog,
            ViewTier::CompactLog => ViewTier::RawLog,
            ViewTier::RawLog => ViewTier::Visual,
        }
    }

    pub fn toggle_debug(self) -> Self {
        if self == ViewTier::RawLog {
            ViewTier::CompactLog
        } else {
            ViewTier::RawLog
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ViewTier::Visual => "VISUAL",
            ViewTier::CompactLog => "COMPACT",
            ViewTier::RawLog => "RAW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalKind {
    None,
    TailscalePrompt,
    SudoPrompt,
    CleanupConfirm,
    QuitCleanupConfirm,
    TailscaleRestoreConfirm,
    SavePathPrompt,
    HistoryOverlay,
    HistoryDeleteConfirm,
    HistoryClearConfirm,
}

#[derive(Default)]
pub struct UiHitboxes {
    pub target_field: Option<Rect>,
    pub scan_dir_field: Option<Rect>,
    pub btn_start: Option<Rect>,
    pub btn_history: Option<Rect>,
    pub btn_quit: Option<Rect>,
    pub sidebar_stages: Vec<(StageId, Rect)>,
    pub verify_items: Vec<(usize, Rect)>,
    pub history_rows: Vec<(usize, Rect)>,
    pub status_bar: Option<Rect>,
}

pub fn contains(rect: Option<Rect>, col: u16, row: u16) -> bool {
    let Some(r) = rect else { return false };
    col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
}

pub struct UiState<'a> {
    pub screen: ScreenMode,
    pub modal: ModalKind,
    pub session: &'a SessionState,
    pub viewed_stage: StageId,
    pub show_results: bool,
    pub logs: &'a [LogEntry],
    pub scroll_offset: usize,
    pub auto_scroll: bool,
    pub spinner_frame: usize,
    pub target_input: &'a str,
    pub target_cursor: usize,
    pub scan_dir_input: &'a str,
    pub scan_dir_cursor: usize,
    pub input_focus: usize,
    pub sudo_input: &'a str,
    pub save_path_input: &'a str,
    pub results_scroll: usize,
    pub save_notice: Option<&'a str>,
    pub verify_cursor: usize,
    pub stage_running: bool,
    pub view_tier: ViewTier,
    pub splash_frame: usize,
    pub step_completed_frames: &'a HashMap<(StageId, usize), usize>,
    pub stage_completed_frames: &'a HashMap<StageId, usize>,
    pub read_only_history: bool,
    pub history_records: &'a [HistoryRecord],
    pub history_cursor: usize,
}

pub fn results_available(ui: &UiState<'_>) -> bool {
    if ui.read_only_history {
        return true;
    }
    let manual_done = !matches!(ui.session.stage(StageId::ManualTests).status, StepStatus::Pending | StepStatus::Running);
    let any_findings = !ui.session.recon_summary.is_empty()
        || !ui.session.ffuf_endpoints.is_empty()
        || !ui.session.nuclei_findings.is_empty()
        || !ui.session.manual_findings.is_empty();
    manual_done || (!ui.stage_running && any_findings)
}

pub fn render(f: &mut Frame, ui: &UiState<'_>) -> UiHitboxes {
    let mut hb = UiHitboxes::default();
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_MAIN)), area);

    if ui.screen == ScreenMode::Splash {
        render_splash_screen(f, area, ui.splash_frame);
        return hb;
    }

    if ui.screen == ScreenMode::TargetInput {
        render_target_input(f, area, ui, &mut hb);
        match ui.modal {
            ModalKind::HistoryOverlay => {
                render_history_overlay(f, area, ui.history_records, ui.history_cursor, &mut hb);
            }
            ModalKind::HistoryDeleteConfirm => {
                let target_label = ui
                    .history_records
                    .get(ui.history_cursor)
                    .map(|r| format!("{} ({})", r.session.target, r.session.started_at))
                    .unwrap_or_else(|| "selected record".into());
                render_confirm_modal(
                    f,
                    area,
                    " Delete History Record ",
                    &format!("Delete scan history for {target_label}? [y/N]"),
                    "Press 'y' to permanently delete this history file, or 'n' / Esc to cancel.",
                );
            }
            ModalKind::HistoryClearConfirm => {
                render_confirm_modal(
                    f,
                    area,
                    " Clear All Scan History ",
                    &format!("Delete all {} saved history records? [y/N]", ui.history_records.len()),
                    "This action is irreversible. Press 'y' to clear all history, or 'n' / Esc to cancel.",
                );
            }
            _ => {}
        }
        return hb;
    }

    let status_height = if area.width < 115 { 4 } else { 3 };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(status_height)])
        .split(area);

    if area.width >= 95 {
        let sidebar_w = if area.width >= 110 { 46 } else { 34 };
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(sidebar_w), Constraint::Min(30)])
            .split(root[0]);

        render_left_column(f, body[0], ui, &mut hb);
        if ui.show_results {
            render_results_pane(f, body[1], ui.session, ui.results_scroll, ui.save_notice);
        } else {
            render_main_pane(f, body[1], ui, &mut hb);
        }
    } else {
        let top_h = if area.height >= 24 { 5 } else { 3 };
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(top_h), Constraint::Min(6)])
            .split(root[0]);

        render_compact_header(f, body[0], ui, &mut hb);
        if ui.show_results {
            render_results_pane(f, body[1], ui.session, ui.results_scroll, ui.save_notice);
        } else {
            render_main_pane(f, body[1], ui, &mut hb);
        }
    }

    hb.status_bar = Some(root[1]);
    render_status_bar(f, root[1], ui, area.width < 115);

    match ui.modal {
        ModalKind::None => {}
        ModalKind::TailscalePrompt => render_confirm_modal(
            f,
            area,
            " Tailscale Foothold Gate ",
            "Turn Tailscale off during this test? [y/N]",
            "Press 'y' to run `sudo tailscale down`, or 'n' / Enter to keep Tailscale UP.",
        ),
        ModalKind::SudoPrompt => render_sudo_modal(f, area, ui.sudo_input),
        ModalKind::CleanupConfirm => render_confirm_modal(
            f,
            area,
            " Confirm Destructive Cleanup ",
            "Clear ~/.bash_history, vacuum systemd journal logs, and restore Tailscale? [y/N]",
            "This action is irreversible. Press 'y' to execute Cleanup, or 'n' / Esc to cancel.",
        ),
        ModalKind::QuitCleanupConfirm => render_confirm_modal(
            f,
            area,
            " Stop & Cleanup Before Quit ",
            "Run Cleanup (clear history/logs) before quitting?",
            "[y] Run Cleanup & Quit   [n] Quit without Cleanup   [Esc] Stay",
        ),
        ModalKind::TailscaleRestoreConfirm => render_confirm_modal(
            f,
            area,
            " Mandatory Tailscale Restore Check ",
            "Tailscale is currently DOWN. Restore Tailscale (`sudo tailscale up`) before exiting? [y/n]",
            "[y] Restore Tailscale & Exit   [n] Leave DOWN & Exit   (Ctrl+C twice within 1s to force-exit)",
        ),
        ModalKind::SavePathPrompt => render_save_path_modal(f, area, ui.save_path_input),
        ModalKind::HistoryOverlay => {
            render_history_overlay(f, area, ui.history_records, ui.history_cursor, &mut hb)
        }
        ModalKind::HistoryDeleteConfirm => {
            let target_label = ui
                .history_records
                .get(ui.history_cursor)
                .map(|r| format!("{} ({})", r.session.target, r.session.started_at))
                .unwrap_or_else(|| "selected record".into());
            render_confirm_modal(
                f,
                area,
                " Delete History Record ",
                &format!("Delete scan history for {target_label}? [y/N]"),
                "Press 'y' to permanently delete this history file, or 'n' / Esc to cancel.",
            );
        }
        ModalKind::HistoryClearConfirm => {
            render_confirm_modal(
                f,
                area,
                " Clear All Scan History ",
                &format!("Delete all {} saved history records? [y/N]", ui.history_records.len()),
                "This action is irreversible. Press 'y' to clear all history, or 'n' / Esc to cancel.",
            );
        }
    }

    hb
}

fn tail_slice(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let skip = count.saturating_sub(max_chars.saturating_sub(3));
        format!("...{}", s.chars().skip(skip).collect::<String>())
    }
}

fn render_splash_screen(f: &mut Frame, area: Rect, splash_frame: usize) {
    let max_cols = ASCII_LOGO[0].chars().count();
    let reveal_cols = ((splash_frame + 1) * max_cols / 10).min(max_cols);

    let mut lines = Vec::new();
    for row in ASCII_LOGO {
        let mut spans = Vec::new();
        for (idx, ch) in row.chars().enumerate() {
            let style = if idx + 2 <= reveal_cols {
                Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD)
            } else if idx <= reveal_cols {
                Style::default().fg(ACCENT_CYAN).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(BG_SURFACE)
            };
            spans.push(Span::styled(ch.to_string(), style));
        }
        lines.push(Line::from(spans));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("  0xarr v{APP_VERSION}  |  Tor-Routed Security Lab  (any key to skip)"),
        Style::default().fg(FG_SECONDARY),
    )));

    let popup = centered_rect(72, 10, area);
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_GREEN))
                .style(Style::default().bg(BG_SURFACE)),
        ),
        popup,
    );
}

fn render_input_spans<'a>(
    value: &str,
    cursor_byte: usize,
    focused: bool,
    max_chars: usize,
    bold: bool,
) -> Vec<Span<'a>> {
    let char_indices: Vec<(usize, char)> = value.char_indices().collect();
    let total_chars = char_indices.len();
    let cursor_char = value[..cursor_byte.min(value.len())].chars().count();

    let (start_char, show_prefix) = if total_chars <= max_chars {
        (0, false)
    } else {
        let half = max_chars / 2;
        let start = cursor_char.saturating_sub(half).min(total_chars.saturating_sub(max_chars));
        (start, start > 0)
    };
    let end_char = (start_char + max_chars).min(total_chars);

    let mut spans = Vec::new();
    let text_style = if bold {
        Style::default().fg(FG_PRIMARY).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(FG_PRIMARY)
    };

    if show_prefix {
        spans.push(Span::styled("...", Style::default().fg(FG_SECONDARY)));
    }

    let before: String = char_indices[start_char..cursor_char.clamp(start_char, end_char)]
        .iter()
        .map(|(_, c)| *c)
        .collect();
    if !before.is_empty() {
        spans.push(Span::styled(before, text_style));
    }

    if focused {
        if cursor_char < end_char {
            let cur_ch = char_indices[cursor_char].1.to_string();
            spans.push(Span::styled(
                cur_ch,
                Style::default().bg(ACCENT_CYAN).fg(BG_MAIN).add_modifier(Modifier::BOLD),
            ));
            let after: String = char_indices[(cursor_char + 1)..end_char]
                .iter()
                .map(|(_, c)| *c)
                .collect();
            if !after.is_empty() {
                spans.push(Span::styled(after, text_style));
            }
        } else {
            spans.push(Span::styled(
                " ",
                Style::default().bg(ACCENT_CYAN).fg(BG_MAIN),
            ));
        }
    } else {
        let rest: String = char_indices[cursor_char.clamp(start_char, end_char)..end_char]
            .iter()
            .map(|(_, c)| *c)
            .collect();
        if !rest.is_empty() {
            spans.push(Span::styled(rest, text_style));
        }
    }

    spans
}

fn render_target_input(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let w_pct = if area.width < 70 { 94 } else { 72 };
    let show_big_logo = area.height >= 22 && area.width >= 64;
    let popup_h = if show_big_logo { 20 } else { 15 };
    let popup = centered_rect(w_pct, popup_h, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(format!(" 0xarr v{APP_VERSION} // AWS Lab Target "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT_GREEN))
        .style(Style::default().bg(BG_SURFACE).fg(FG_PRIMARY));

    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let max_input_w = inner.width.saturating_sub(8) as usize;

    let mut lines = Vec::new();
    let mut logo_rows = 0u16;
    if show_big_logo && inner.width >= 42 {
        for row in ASCII_LOGO {
            lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
            )));
            logo_rows += 1;
        }
    } else {
        lines.push(Line::from(Span::styled(
            " 0xarr",
            Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
        )));
        logo_rows += 1;
    }
    lines.push(Line::from(Span::styled(
        format!("  v{APP_VERSION}  |  Tor-Routed Security Lab"),
        Style::default().fg(FG_SECONDARY),
    )));
    lines.push(Line::from(""));

    let target_row_y = inner.y + logo_rows + 2;
    hb.target_field = Some(Rect::new(inner.x, target_row_y, inner.width, 2));

    let t_label_col = if ui.input_focus == 0 { ACCENT_CYAN } else { FG_SECONDARY };
    lines.push(Line::from(Span::styled(
        "1. Target URL / Host (http://, https://, or bare host):",
        Style::default().fg(t_label_col),
    )));
    let mut t_spans = vec![Span::styled(
        if ui.input_focus == 0 { " > " } else { "   " },
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )];
    t_spans.extend(render_input_spans(
        ui.target_input,
        ui.target_cursor,
        ui.input_focus == 0,
        max_input_w.max(10),
        true,
    ));
    lines.push(Line::from(t_spans));
    lines.push(Line::from(""));

    let dir_row_y = target_row_y + 3;
    hb.scan_dir_field = Some(Rect::new(inner.x, dir_row_y, inner.width, 2));

    let d_label_col = if ui.input_focus == 1 { ACCENT_CYAN } else { FG_SECONDARY };
    lines.push(Line::from(Span::styled(
        "2. Scan Output Directory (unique per URL/run):",
        Style::default().fg(d_label_col),
    )));
    let mut d_spans = vec![Span::styled(
        if ui.input_focus == 1 { " > " } else { "   " },
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )];
    d_spans.extend(render_input_spans(
        ui.scan_dir_input,
        ui.scan_dir_cursor,
        ui.input_focus == 1,
        max_input_w.max(10),
        false,
    ));
    lines.push(Line::from(d_spans));
    lines.push(Line::from(""));

    let btn_y = dir_row_y + 3;
    let third = (inner.width / 3).max(8);
    hb.btn_start = Some(Rect::new(inner.x, btn_y, third, 1));
    hb.btn_history = Some(Rect::new(inner.x + third, btn_y, third, 1));
    hb.btn_quit = Some(Rect::new(inner.x + third * 2, btn_y, inner.width.saturating_sub(third * 2), 1));

    lines.push(Line::from(vec![
        Span::styled("[Enter] Start  ", Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD)),
        Span::styled("[Tab] Switch  ", Style::default().fg(ACCENT_BLUE)),
        Span::styled("[Ctrl+A/K/U] Edit  ", Style::default().fg(FG_SECONDARY)),
        Span::styled(
            format!("[Ctrl+H] History ({})  ", ui.history_records.len()),
            Style::default().fg(ACCENT_PURPLE),
        ),
        Span::styled("[Esc] Quit", Style::default().fg(ACCENT_RED)),
    ]));

    let para = Paragraph::new(lines).wrap(Wrap { trim: false });
    f.render_widget(para, inner);
}

fn render_left_column(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let show_big_logo = area.height >= 24 && area.width >= 44;
    let logo_h = if show_big_logo { 9 } else { 3 };

    let cols = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(logo_h), Constraint::Min(6)])
        .split(area);

    let mut logo_lines = Vec::new();
    if show_big_logo {
        for row in ASCII_LOGO {
            logo_lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
            )));
        }
        logo_lines.push(Line::from(Span::styled(
            format!("  v{APP_VERSION}  //  Tor Security Lab"),
            Style::default().fg(FG_SECONDARY),
        )));
    } else {
        logo_lines.push(Line::from(vec![
            Span::styled(" 0xarr ", Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD)),
            Span::styled(format!("v{APP_VERSION}"), Style::default().fg(FG_SECONDARY)),
        ]));
    }

    let logo_box = Paragraph::new(logo_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_GREEN))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(logo_box, cols[0]);

    render_sidebar_stages(f, cols[1], ui, hb);
}

fn render_compact_header(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let done_stages = StageId::SIDEBAR
        .iter()
        .filter(|id| matches!(ui.session.stage(**id).status, StepStatus::Done | StepStatus::Warn | StepStatus::Skipped))
        .count();
    let rem = remaining_eta_secs(ui.session);
    let eta_str = if done_stages == StageId::SIDEBAR.len() && !ui.stage_running {
        "Complete".to_string()
    } else {
        format!("ETA {}", format_eta(rem))
    };
    let mode_tag = if ui.read_only_history { " [READ-ONLY]" } else { "" };

    let mut stage_spans: Vec<Span> = Vec::new();
    let mut x_cursor = area.x + 1;
    for (i, st_id) in StageId::SIDEBAR.iter().enumerate() {
        let st = ui.session.stage(*st_id);
        let g = st.status.glyph(ui.spinner_frame);
        let col = if st.id == ui.viewed_stage {
            ACCENT_CYAN
        } else {
            status_color(st.status)
        };
        let label = format!("{}:{} ", i + 1, g);
        hb.sidebar_stages.push((st.id, Rect::new(x_cursor, area.y + 2, label.len() as u16, 1)));
        x_cursor += label.len() as u16;
        stage_spans.push(Span::styled(label, Style::default().fg(col)));
    }

    let lines = vec![
        Line::from(vec![
            Span::styled(" 0xarr ", Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD)),
            Span::styled(format!("v{APP_VERSION}{mode_tag}"), Style::default().fg(FG_SECONDARY)),
            Span::styled(
                format!(" | Stages ({done_stages}/{}) | {eta_str}", StageId::SIDEBAR.len()),
                Style::default().fg(ACCENT_CYAN),
            ),
        ]),
        Line::from(stage_spans),
    ];

    let header = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_GREEN))
            .style(Style::default().bg(BG_SURFACE)),
    );
    f.render_widget(header, area);
}

fn render_sidebar_stages(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let items: Vec<ListItem> = StageId::SIDEBAR
        .iter()
        .enumerate()
        .map(|(idx, st_id)| {
            let st = ui.session.stage(*st_id);
            hb.sidebar_stages
                .push((st.id, Rect::new(area.x + 1, area.y + 1 + idx as u16, area.width.saturating_sub(2), 1)));

            let glyph = st.status.glyph(ui.spinner_frame);
            let color = status_color(st.status);
            let is_viewed = !ui.show_results && st.id == ui.viewed_stage;
            let is_current = st.id == ui.session.current_stage;

            let prefix = if is_current { ">" } else { " " };
            let progress = if st.status != StepStatus::Pending || is_current {
                format!(" ({}/{})", st.done_count(), st.total_count())
            } else {
                String::new()
            };

            let style = if is_viewed {
                Style::default()
                    .bg(BG_ELEVATED)
                    .fg(FG_PRIMARY)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(FG_SECONDARY)
            };

            ListItem::new(Line::from(vec![
                Span::styled(format!("{prefix} "), Style::default().fg(ACCENT_CYAN)),
                Span::styled(format!("{glyph} "), Style::default().fg(color)),
                Span::styled(format!("{}. {}{}", idx + 1, st.id.title(), progress), style),
            ]))
        })
        .collect();

    let done_stages = StageId::SIDEBAR
        .iter()
        .filter(|id| matches!(ui.session.stage(**id).status, StepStatus::Done | StepStatus::Warn | StepStatus::Skipped))
        .count();
    let total_stages = StageId::SIDEBAR.len();
    let rem = remaining_eta_secs(ui.session);
    let eta_part = if done_stages == total_stages && !ui.stage_running {
        "Complete".to_string()
    } else {
        format!("ETA {}", format_eta(rem))
    };
    let title = format!(" Stages ({done_stages}/{total_stages}) | {eta_part} ");

    let list = List::new(items).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_BLUE))
            .style(Style::default().bg(BG_SURFACE)),
    );

    f.render_widget(list, area);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactLogLine {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
    pub count: usize,
}

fn log_collapse_key(entry: &LogEntry) -> Option<String> {
    let clean = sanitize_for_tui(&entry.message);
    let lower = clean.to_ascii_lowercase();
    if lower.contains("403 forbidden") || lower.contains("status: 403") || lower.contains("[status: 403") {
        return Some("403_forbidden".to_string());
    }
    if lower.contains("ffuf") && lower.contains("status:") {
        return Some("ffuf_status".to_string());
    }
    if entry.level == LogLevel::Debug && clean.starts_with('[') && clean.contains("Status:") {
        return Some("tool_status_line".to_string());
    }
    None
}

pub fn compact_stage_logs(
    logs: &[LogEntry],
    stage: StageId,
    include_debug: bool,
) -> (Vec<CompactLogLine>, usize) {
    let stage_logs: Vec<&LogEntry> = logs.iter().filter(|l| l.stage == stage).collect();
    let total_stage_lines = stage_logs.len();
    let mut out: Vec<CompactLogLine> = Vec::new();

    for entry in stage_logs {
        if !include_debug && entry.level == LogLevel::Debug {
            continue;
        }
        let clean = sanitize_for_tui(&entry.message);
        let key = log_collapse_key(entry);

        if let Some(last) = out.last_mut() {
            let same_exact = last.level == entry.level && last.message == clean;
            let same_key = key.is_some()
                && last.level == entry.level
                && log_collapse_key(&LogEntry {
                    timestamp: last.timestamp.clone(),
                    stage,
                    level: last.level,
                    message: last.message.clone(),
                }) == key;

            if same_exact || same_key {
                last.count += 1;
                last.timestamp = entry.timestamp.clone();
                continue;
            }
        }

        out.push(CompactLogLine {
            timestamp: entry.timestamp.clone(),
            level: entry.level,
            message: clean,
            count: 1,
        });
    }

    (out, total_stage_lines)
}

fn render_main_pane(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let stage = ui.session.stage(ui.viewed_stage);
    let raw_check_h = if ui.viewed_stage == StageId::ServerSideVerification {
        (ui.session.verification_items.len() as u16) * 2 + 2
    } else {
        (stage.steps.len() as u16) + 2
    };
    let max_check_h = (area.height / 2).clamp(4, 12);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(raw_check_h.min(max_check_h)),
            Constraint::Min(4),
        ])
        .split(area);

    let ro_tag = if ui.read_only_history { " [READ-ONLY HISTORY]" } else { "" };
    let stage_eta = format_eta(stage.id.estimated_secs());

    if ui.viewed_stage == StageId::ServerSideVerification {
        let mut rows: Vec<ListItem> = Vec::new();
        for (i, item) in ui.session.verification_items.iter().enumerate() {
            let row_y = chunks[0].y + 1 + (i as u16) * 2;
            hb.verify_items.push((i, Rect::new(chunks[0].x + 1, row_y, chunks[0].width.saturating_sub(2), 2)));

            let mark = if item.checked { "[x]" } else { "[ ]" };
            let mark_color = if item.checked { ACCENT_GREEN } else { ACCENT_AMBER };
            let style = if i == ui.verify_cursor {
                Style::default().bg(BG_ELEVATED).fg(FG_PRIMARY)
            } else {
                Style::default().fg(FG_SECONDARY)
            };
            rows.push(ListItem::new(Line::from(vec![
                Span::styled(format!(" {mark} "), Style::default().fg(mark_color)),
                Span::styled(item.label.clone(), style),
            ])));
            rows.push(ListItem::new(Line::from(Span::styled(
                format!("     {}", item.detail),
                Style::default().fg(FG_SECONDARY),
            ))));
        }

        let list = List::new(rows).block(
            Block::default()
                .title(format!(" Server-Side Verification ([Space]/Click toggle, [Enter] -> Cleanup){ro_tag} "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_AMBER))
                .style(Style::default().bg(BG_SURFACE)),
        );
        f.render_widget(list, chunks[0]);
    } else {
        let step_items: Vec<ListItem> = stage
            .steps
            .iter()
            .enumerate()
            .map(|(step_idx, s)| {
                let glyph = s.status.glyph(ui.spinner_frame);
                let mut col = status_color(s.status);
                if s.status == StepStatus::Done {
                    if let Some(&done_at) = ui.step_completed_frames.get(&(ui.viewed_stage, step_idx)) {
                        let age = ui.spinner_frame.saturating_sub(done_at);
                        if age < 2 {
                            col = FG_SECONDARY;
                        } else if age < 4 {
                            col = ACCENT_CYAN;
                        }
                    }
                }
                let detail = s
                    .detail
                    .as_ref()
                    .map(|d| format!("  [{d}]"))
                    .unwrap_or_default();
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {glyph} "), Style::default().fg(col)),
                    Span::styled(s.label.clone(), Style::default().fg(FG_PRIMARY)),
                    Span::styled(detail, Style::default().fg(col)),
                ]))
            })
            .collect();

        let list = List::new(step_items).block(
            Block::default()
                .title(format!(" {} Checklist (Est ~{stage_eta}){ro_tag} ", stage.id.title()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_CYAN))
                .style(Style::default().bg(BG_SURFACE)),
        );
        f.render_widget(list, chunks[0]);
    }

    let dbg_tag = if ui.view_tier == ViewTier::RawLog {
        "Debug:ON"
    } else {
        "Debug:OFF"
    };
    let scroll_tag = if ui.auto_scroll {
        "AUTO-SCROLL"
    } else {
        "PAUSED (G)"
    };

    if ui.view_tier == ViewTier::Visual && ui.viewed_stage != StageId::ServerSideVerification {
        let visual_lines = build_stage_visual_lines(ui, chunks[1].width.saturating_sub(2) as usize);
        let title = format!(
            " Output [Tier: {} | [v] View | [d] {dbg_tag}] ",
            ui.view_tier.label()
        );
        let para = Paragraph::new(visual_lines)
            .block(
                Block::default()
                    .title(title)
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(ACCENT_BLUE))
                    .style(Style::default().bg(BG_SURFACE)),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(para, chunks[1]);
        return;
    }

    let include_debug = ui.view_tier == ViewTier::RawLog;
    let (compacted, total_raw) = compact_stage_logs(ui.logs, ui.viewed_stage, include_debug);

    let inner_height = chunks[1].height.saturating_sub(2) as usize;
    let total = compacted.len();
    let max_offset = total.saturating_sub(inner_height);
    let offset = if ui.auto_scroll {
        max_offset
    } else {
        ui.scroll_offset.min(max_offset)
    };

    let visible_lines: Vec<Line> = compacted
        .iter()
        .skip(offset)
        .take(inner_height.max(1))
        .map(|entry| {
            let (tag_col, msg_col) = match entry.level {
                LogLevel::Info => (ACCENT_GREEN, FG_PRIMARY),
                LogLevel::Warn => (ACCENT_AMBER, ACCENT_AMBER),
                LogLevel::Error => (ACCENT_RED, ACCENT_RED),
                LogLevel::Debug => (ACCENT_PURPLE, FG_SECONDARY),
            };
            let mut spans = vec![
                Span::styled(format!("{} ", entry.timestamp), Style::default().fg(FG_SECONDARY)),
                Span::styled(format!("{} ", entry.level.tag()), Style::default().fg(tag_col)),
                Span::styled(entry.message.clone(), Style::default().fg(msg_col)),
            ];
            if entry.count > 1 {
                spans.push(Span::styled(
                    format!(" (x{} similar)", entry.count),
                    Style::default().fg(ACCENT_PURPLE).add_modifier(Modifier::BOLD),
                ));
            }
            Line::from(spans)
        })
        .collect();

    let log_title = format!(
        " Output ({total}/{total_raw} lines) [Tier: {} | [v] View | [d] {dbg_tag}] [{scroll_tag}] ",
        ui.view_tier.label()
    );

    let log_para = Paragraph::new(visible_lines)
        .block(
            Block::default()
                .title(log_title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(FG_SECONDARY))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(log_para, chunks[1]);
}

fn build_stage_visual_lines<'a>(ui: &UiState<'_>, inner_width: usize) -> Vec<Line<'a>> {
    let stage = ui.session.stage(ui.viewed_stage);
    let mut lines: Vec<Line<'a>> = Vec::new();

    if let Some(&done_at) = ui.stage_completed_frames.get(&ui.viewed_stage) {
        let age = ui.spinner_frame.saturating_sub(done_at);
        let stage_log_count = ui.logs.iter().filter(|l| l.stage == ui.viewed_stage).count();
        let summary_text = format!(
            "  [Steps: {}/{}] + [Events: {}]  >>>  {} Complete",
            stage.done_count(),
            stage.total_count(),
            stage_log_count,
            ui.viewed_stage.title()
        );
        let col = if age < 3 {
            ACCENT_BLUE
        } else if age < 6 {
            ACCENT_PURPLE
        } else {
            ACCENT_GREEN
        };
        lines.push(Line::from(Span::styled(
            summary_text,
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(""));
    }

    match ui.viewed_stage {
        StageId::Recon => {
            // Port scan sweep derived strictly from NMAP_PORTS ("80,443")
            let ports: Vec<&str> = NMAP_PORTS.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
            let nmap_status = stage.steps.first().map(|s| s.status).unwrap_or(StepStatus::Pending);
            let mut port_spans = vec![Span::styled("  Port Scan Sweep : ", Style::default().fg(FG_SECONDARY))];
            let active_idx = if !ports.is_empty() { ui.spinner_frame % ports.len() } else { 0 };
            for (i, port) in ports.iter().enumerate() {
                let is_open = ui.session.recon_summary.iter().any(|l| l.contains(&format!("{port}/tcp")) && l.contains("open"));
                let (badge, col) = if is_open {
                    (format!("[{port}:OPEN] "), ACCENT_GREEN)
                } else if nmap_status == StepStatus::Running && i == active_idx {
                    (format!("[{port}:SCAN] "), ACCENT_CYAN)
                } else if nmap_status == StepStatus::Done {
                    (format!("[{port}:DONE] "), FG_SECONDARY)
                } else {
                    (format!("[{port}:WAIT] "), FG_SECONDARY)
                };
                port_spans.push(Span::styled(badge, Style::default().fg(col).add_modifier(Modifier::BOLD)));
            }
            lines.push(Line::from(port_spans));

            // TLS handshake visual for ssl-checker (step 4)
            let tls_status = stage.steps.get(4).map(|s| s.status).unwrap_or(StepStatus::Pending);
            let tls_phase = ui.spinner_frame % 3;
            let tls_labels = ["ClientHello", "TLS 1.x", "Cert Chain"];
            let mut tls_spans = vec![Span::styled("  TLS Handshake   : ", Style::default().fg(FG_SECONDARY))];
            for (i, lbl) in tls_labels.iter().enumerate() {
                let col = match tls_status {
                    StepStatus::Done => ACCENT_GREEN,
                    StepStatus::Warn => ACCENT_AMBER,
                    StepStatus::Running if i == tls_phase => ACCENT_CYAN,
                    StepStatus::Running if i < tls_phase => ACCENT_BLUE,
                    _ => FG_SECONDARY,
                };
                tls_spans.push(Span::styled(format!("[{lbl}]"), Style::default().fg(col)));
                if i + 1 < tls_labels.len() {
                    tls_spans.push(Span::styled(" -> ", Style::default().fg(FG_SECONDARY)));
                }
            }
            lines.push(Line::from(tls_spans));
            lines.push(Line::from(""));
            lines.extend(render_tool_stream_rows(stage, ui));
        }
        StageId::EndpointDiscovery => {
            // Block-grid for ffuf results
            let eps = &ui.session.ffuf_endpoints;
            let ffuf_status = stage.steps.get(1).map(|s| s.status).unwrap_or(StepStatus::Pending);
            let cols = (inner_width.saturating_sub(4) / 2).clamp(10, 40);
            let total_cells = eps.len().max(if ffuf_status == StepStatus::Running { cols * 3 } else { cols });
            let max_cells = (cols * 6).min(total_cells);

            lines.push(Line::from(vec![
                Span::styled("  Endpoint Grid   : ", Style::default().fg(FG_SECONDARY)),
                Span::styled("■ 2xx  ", Style::default().fg(ACCENT_GREEN)),
                Span::styled("■ 3xx  ", Style::default().fg(ACCENT_AMBER)),
                Span::styled("■ 4xx/5xx  ", Style::default().fg(ACCENT_RED)),
                Span::styled("▪ pending", Style::default().fg(FG_SECONDARY)),
            ]));

            for row_start in (0..max_cells).step_by(cols) {
                let mut row_spans = vec![Span::raw("  ")];
                for idx in row_start..(row_start + cols).min(max_cells) {
                    if let Some(ep) = eps.get(idx) {
                        let col = if (200..300).contains(&ep.status) {
                            ACCENT_GREEN
                        } else if (300..400).contains(&ep.status) {
                            ACCENT_AMBER
                        } else {
                            ACCENT_RED
                        };
                        row_spans.push(Span::styled("■ ", Style::default().fg(col)));
                    } else if ffuf_status == StepStatus::Running && idx == (ui.spinner_frame % max_cells) {
                        row_spans.push(Span::styled("▪ ", Style::default().fg(ACCENT_CYAN)));
                    } else {
                        row_spans.push(Span::styled("▪ ", Style::default().fg(FG_SECONDARY)));
                    }
                }
                lines.push(Line::from(row_spans));
            }
            lines.push(Line::from(Span::styled(
                format!(
                    "  Discovered: {} ffuf paths | {} main.js routes | SPA fallback: {} bytes",
                    eps.len(),
                    ui.session.main_js_routes.len(),
                    ui.session.spa_fallback_len.map(|n| n.to_string()).unwrap_or_else(|| "?".into())
                ),
                Style::default().fg(ACCENT_CYAN),
            )));
            lines.push(Line::from(""));
            lines.extend(render_tool_stream_rows(stage, ui));
        }
        _ => {
            lines.extend(render_tool_stream_rows(stage, ui));
        }
    }

    // Latest non-debug status cue at the bottom of Visual view
    if let Some(last) = ui
        .logs
        .iter()
        .rev()
        .find(|l| l.stage == ui.viewed_stage && l.level != LogLevel::Debug)
    {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("  Latest cue      : ", Style::default().fg(FG_SECONDARY)),
            Span::styled(
                tail_slice(&sanitize_for_tui(&last.message), inner_width.saturating_sub(20).max(16)),
                Style::default().fg(ACCENT_CYAN),
            ),
        ]));
    }

    lines
}

fn render_tool_stream_rows<'a>(stage: &crate::model::StageState, ui: &UiState<'_>) -> Vec<Line<'a>> {
    let mut rows = Vec::new();
    for s in &stage.steps {
        let bar_w = 8usize;
        let (bar_str, bar_col) = match s.status {
            StepStatus::Done => ("████████".to_string(), ACCENT_GREEN),
            StepStatus::Warn => ("██████░░".to_string(), ACCENT_AMBER),
            StepStatus::Failed => ("✗✗✗✗✗✗✗✗".to_string(), ACCENT_RED),
            StepStatus::Skipped => ("--------".to_string(), FG_SECONDARY),
            StepStatus::Pending => ("░░░░░░░░".to_string(), FG_SECONDARY),
            StepStatus::Running => {
                let pos = ui.spinner_frame % bar_w;
                let mut buf = String::with_capacity(bar_w);
                for i in 0..bar_w {
                    if i == pos || i == (pos + 1) % bar_w {
                        buf.push('▓');
                    } else {
                        buf.push('░');
                    }
                }
                (buf, ACCENT_CYAN)
            }
        };
        let detail = s.detail.as_deref().unwrap_or("");
        rows.push(Line::from(vec![
            Span::styled(format!("  {} ", s.status.glyph(ui.spinner_frame)), Style::default().fg(bar_col)),
            Span::styled(format!("[{bar_str}] "), Style::default().fg(bar_col)),
            Span::styled(format!("{:<24} ", tail_slice(&s.id, 24)), Style::default().fg(FG_PRIMARY)),
            Span::styled(detail.to_string(), Style::default().fg(FG_SECONDARY)),
        ]));
    }
    rows
}

fn render_results_pane(
    f: &mut Frame,
    area: Rect,
    session: &SessionState,
    scroll: usize,
    save_notice: Option<&str>,
) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(" Target   : ", Style::default().fg(FG_SECONDARY)),
        Span::styled(session.base_url(), Style::default().fg(ACCENT_CYAN).add_modifier(Modifier::BOLD)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" Tor Exit : ", Style::default().fg(FG_SECONDARY)),
        Span::styled(
            session.tor_exit_ip.as_deref().unwrap_or("none"),
            Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
        ),
        Span::styled("   |   Elapsed: ", Style::default().fg(FG_SECONDARY)),
        Span::styled(
            format!("{}m {:02}s", session.elapsed_secs / 60, session.elapsed_secs % 60),
            Style::default().fg(FG_PRIMARY),
        ),
    ]));
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        "── 1. RECON SUMMARY ──────────────────────────────────────────",
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )));
    if session.recon_summary.is_empty() {
        lines.push(Line::from(Span::styled("   No recon output recorded.", Style::default().fg(FG_SECONDARY))));
    } else {
        for r in &session.recon_summary {
            lines.push(Line::from(Span::styled(format!("   {r}"), Style::default().fg(FG_PRIMARY))));
        }
    }
    lines.push(Line::from(""));

    let waf_403_count = session.ffuf_endpoints.iter().filter(|e| e.status == 403).count();
    let interesting_eps: Vec<_> = session
        .ffuf_endpoints
        .iter()
        .filter(|e| e.status != 403)
        .collect();

    lines.push(Line::from(Span::styled(
        format!(
            "── 2. ENDPOINTS ({} interesting, {} WAF-blocked 403, {} main.js routes) ──",
            interesting_eps.len(),
            waf_403_count,
            session.main_js_routes.len()
        ),
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )));
    if waf_403_count > 0 {
        lines.push(Line::from(Span::styled(
            format!("   [403] WAF blocked {waf_403_count} fuzzed paths (grouped)"),
            Style::default().fg(ACCENT_RED),
        )));
    }
    if interesting_eps.is_empty() && waf_403_count == 0 {
        lines.push(Line::from(Span::styled("   No endpoints discovered.", Style::default().fg(FG_SECONDARY))));
    } else {
        for ep in interesting_eps.iter().take(25) {
            let col = if ep.status == 200 { ACCENT_GREEN } else { ACCENT_AMBER };
            lines.push(Line::from(vec![
                Span::styled(format!("   [{}] ", ep.status), Style::default().fg(col)),
                Span::styled(format!("{:<8} ", ep.length), Style::default().fg(FG_SECONDARY)),
                Span::styled(ep.path.clone(), Style::default().fg(FG_PRIMARY)),
            ]));
        }
    }
    for route in session.main_js_routes.iter().take(15) {
        lines.push(Line::from(Span::styled(format!("   [JS] {route}"), Style::default().fg(ACCENT_CYAN))));
    }
    for note in &session.endpoint_notes {
        lines.push(Line::from(Span::styled(format!("   [EP] {note}"), Style::default().fg(FG_PRIMARY))));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        format!("── 3. VULNERABILITY FINDINGS ({} via Nuclei) ──────────────────", session.nuclei_findings.len()),
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )));
    if session.nuclei_findings.is_empty() {
        lines.push(Line::from(Span::styled("   No Nuclei findings recorded.", Style::default().fg(FG_SECONDARY))));
    } else {
        for nf in &session.nuclei_findings {
            let col = match nf.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => ACCENT_RED,
                "medium" => ACCENT_AMBER,
                _ => ACCENT_GREEN,
            };
            lines.push(Line::from(vec![
                Span::styled(format!("   [{}] ", nf.severity.to_uppercase()), Style::default().fg(col)),
                Span::styled(format!("{} -> ", nf.template_id), Style::default().fg(FG_PRIMARY)),
                Span::styled(nf.matched_at.clone(), Style::default().fg(ACCENT_CYAN)),
            ]));
        }
    }
    for note in &session.vuln_notes {
        lines.push(Line::from(Span::styled(format!("   [CMS] {note}"), Style::default().fg(ACCENT_AMBER))));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        "── 4. MANUAL PROBES & WAF CHECKS ─────────────────────────────",
        Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
    )));
    if session.manual_findings.is_empty() {
        lines.push(Line::from(Span::styled("   No manual probe notes recorded.", Style::default().fg(FG_SECONDARY))));
    } else {
        for mf in &session.manual_findings {
            let col = if mf.contains("403") { ACCENT_RED } else { FG_PRIMARY };
            lines.push(Line::from(Span::styled(format!("   {mf}"), Style::default().fg(col))));
        }
    }

    if let Some(notice) = save_notice {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("   {notice}"),
            Style::default().fg(ACCENT_GREEN).add_modifier(Modifier::BOLD),
        )));
    }

    let block = Block::default()
        .title(" Scan Results Summary ([Tab] Back to Stage Logs) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(ACCENT_PURPLE))
        .style(Style::default().bg(BG_SURFACE));

    let inner = block.inner(area);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    let view_h = chunks[0].height as usize;
    let max_scroll = lines.len().saturating_sub(view_h);
    let offset = scroll.min(max_scroll);
    let visible: Vec<Line> = lines.into_iter().skip(offset).take(view_h.max(1)).collect();

    f.render_widget(block, area);
    f.render_widget(Paragraph::new(visible).wrap(Wrap { trim: false }), chunks[0]);
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(
                " Auto-saved to {}/result.md | [p] Save As  [j/k/Wheel] Scroll  [Tab] Logs",
                session.scan_dir
            ),
            Style::default().fg(ACCENT_AMBER),
        ))),
        chunks[1],
    );
}

fn render_status_bar(f: &mut Frame, area: Rect, ui: &UiState<'_>, compact: bool) {
    let ts_col = match ui.session.tailscale {
        TailscaleState::Down => ACCENT_GREEN,
        TailscaleState::Up => ACCENT_AMBER,
        TailscaleState::Unknown => FG_SECONDARY,
    };
    let tor_str = ui.session.tor_exit_ip.as_deref().unwrap_or("pending");
    let tor_col = if ui.session.tor_exit_ip.is_some() {
        ACCENT_GREEN
    } else {
        ACCENT_AMBER
    };

    let mins = ui.session.elapsed_secs / 60;
    let secs = ui.session.elapsed_secs % 60;
    let eta = format_eta(remaining_eta_secs(ui.session));
    let can_results = results_available(ui);
    let dbg_hint = if ui.view_tier == ViewTier::RawLog { "[d] Debug:ON" } else { "[d] Debug:OFF" };

    let action_hint: String = if ui.read_only_history {
        if ui.show_results {
            "[b/Esc] Back to Live  [Tab] Logs  [y] Save  [q] Quit".into()
        } else {
            format!("[b/Esc] Back to Live  [Tab] Results  [v] View  {dbg_hint}  [1-5] Stage  [q] Quit")
        }
    } else if ui.show_results {
        "[Tab/Esc] Stage Logs  [y] Save result.md  [p] Save As  [j/k] Scroll  [q] Quit".into()
    } else if ui.stage_running {
        format!("[v] View  {dbg_hint}  [j/k/Wheel] Scroll  [1-5] Stage  [h] History  [q] Stop/Quit")
    } else if ui.viewed_stage == StageId::ServerSideVerification {
        if can_results {
            "[Space] Toggle  [Enter] Cleanup  [Tab] Results  [h] History  [q] Quit".into()
        } else {
            "[Space] Toggle  [Enter] Cleanup  [h] History  [q] Quit".into()
        }
    } else if can_results {
        format!("[Tab] Results  [v] View  {dbg_hint}  [h] History  [1-5] Stage  [q] Cleanup/Quit")
    } else {
        format!("[v] View  {dbg_hint}  [j/k/Wheel] Scroll  [h] History  [1-5] Stage  [q] Cleanup/Quit")
    };

    let info_line = Line::from(vec![
        Span::styled(" Target: ", Style::default().fg(FG_SECONDARY)),
        Span::styled(
            tail_slice(&ui.session.base_url(), 38),
            Style::default().fg(ACCENT_CYAN).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | TS: ", Style::default().fg(FG_SECONDARY)),
        Span::styled(
            ui.session.tailscale.label(),
            Style::default().fg(ts_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | Tor: ", Style::default().fg(FG_SECONDARY)),
        Span::styled(tor_str, Style::default().fg(tor_col).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" | {mins:02}:{secs:02} (ETA {eta})"), Style::default().fg(FG_SECONDARY)),
    ]);

    let lines = if compact {
        vec![
            info_line,
            Line::from(Span::styled(format!(" {action_hint}"), Style::default().fg(ACCENT_BLUE))),
        ]
    } else {
        let mut combined = info_line;
        combined.spans.push(Span::styled(" | ", Style::default().fg(FG_SECONDARY)));
        combined.spans.push(Span::styled(action_hint, Style::default().fg(ACCENT_BLUE)));
        vec![combined]
    };

    let bar = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(if ui.read_only_history { ACCENT_AMBER } else { ACCENT_BLUE }))
                .style(Style::default().bg(BG_SURFACE)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(bar, area);
}

fn render_confirm_modal(f: &mut Frame, area: Rect, title: &str, question: &str, hint: &str) {
    let w_pct = if area.width < 80 { 92 } else { 68 };
    let popup = centered_rect(w_pct, 9, area);
    f.render_widget(Clear, popup);

    let text = vec![
        Line::from(""),
        Line::from(Span::styled(
            question,
            Style::default().fg(ACCENT_AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(hint, Style::default().fg(FG_SECONDARY))),
    ];

    let para = Paragraph::new(text)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(ACCENT_AMBER))
                .style(Style::default().bg(BG_ELEVATED)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(para, popup);
}

fn render_sudo_modal(f: &mut Frame, area: Rect, input: &str) {
    let w_pct = if area.width < 70 { 90 } else { 56 };
    let popup = centered_rect(w_pct, 8, area);
    f.render_widget(Clear, popup);

    let masked = "*".repeat(input.len());
    let text = vec![
        Line::from(Span::styled(
            "Enter sudo password (kept in memory only):",
            Style::default().fg(ACCENT_AMBER),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(ACCENT_GREEN)),
            Span::styled(masked, Style::default().fg(FG_PRIMARY)),
            Span::styled(" ", Style::default().bg(ACCENT_CYAN).fg(BG_MAIN)),
        ]),
        Line::from(""),
        Line::from(Span::styled("[Enter] Submit   [Esc] Cancel", Style::default().fg(FG_SECONDARY))),
    ];

    let para = Paragraph::new(text).block(
        Block::default()
            .title(" Sudo Authentication ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_AMBER))
            .style(Style::default().bg(BG_ELEVATED)),
    );
    f.render_widget(para, popup);
}

fn render_save_path_modal(f: &mut Frame, area: Rect, input: &str) {
    let w_pct = if area.width < 80 { 94 } else { 70 };
    let popup = centered_rect(w_pct, 9, area);
    f.render_widget(Clear, popup);

    let max_w = popup.width.saturating_sub(8) as usize;
    let visible = tail_slice(input, max_w.max(10));

    let text = vec![
        Line::from(Span::styled(
            "Save clean Markdown report (result.md) to path:",
            Style::default().fg(ACCENT_CYAN),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(ACCENT_GREEN)),
            Span::styled(visible, Style::default().fg(FG_PRIMARY).add_modifier(Modifier::BOLD)),
            Span::styled(" ", Style::default().bg(ACCENT_CYAN).fg(BG_MAIN)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Enter] Save   [Ctrl+U] Clear   [Esc] Cancel",
            Style::default().fg(FG_SECONDARY),
        )),
    ];

    let para = Paragraph::new(text).block(
        Block::default()
            .title(" Save Scan Report ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_GREEN))
            .style(Style::default().bg(BG_ELEVATED)),
    );
    f.render_widget(para, popup);
}

fn render_history_overlay(
    f: &mut Frame,
    area: Rect,
    records: &[HistoryRecord],
    cursor: usize,
    hb: &mut UiHitboxes,
) {
    let w_pct = if area.width < 95 { 96 } else { 88 };
    let popup = centered_rect(w_pct, area.height.saturating_sub(4).min(24), area);
    f.render_widget(Clear, popup);

    let rows: Vec<Row> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            hb.history_rows
                .push((i, Rect::new(popup.x + 1, popup.y + 2 + i as u16, popup.width.saturating_sub(2), 1)));

            let s = &rec.session;
            let row_style = if i == cursor {
                Style::default().bg(BG_ELEVATED).fg(FG_PRIMARY).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(FG_SECONDARY)
            };
            Row::new(vec![
                Cell::from(format!("#{}", records.len() - i)),
                Cell::from(s.started_at.clone()),
                Cell::from(s.target.clone()),
                Cell::from(s.tor_exit_ip.clone().unwrap_or_else(|| "-".into())),
                Cell::from(s.ffuf_endpoints.len().to_string()),
                Cell::from(s.nuclei_findings.len().to_string()),
                Cell::from(s.current_stage.title()),
            ])
            .style(row_style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(19),
            Constraint::Min(18),
            Constraint::Length(16),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new(["Run", "Started", "Target", "Tor IP", "Paths", "Vulns", "Stage"])
            .style(Style::default().fg(ACCENT_CYAN).add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .title(" Scan History (Read-Only) | [j/k] Select  [Enter] Open  [d] Delete  [D] Clear All  [Esc] Close ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(ACCENT_PURPLE))
            .style(Style::default().bg(BG_SURFACE)),
    );

    f.render_widget(table, popup);
}

fn sanitize_for_tui(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else if c.is_control() {
            if c == '\t' || c == '\n' {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn remaining_eta_secs(session: &SessionState) -> u64 {
    StageId::SIDEBAR
        .iter()
        .map(|id| session.stage(*id))
        .filter(|st| !matches!(st.status, StepStatus::Done | StepStatus::Warn | StepStatus::Skipped))
        .map(|st| st.id.estimated_secs())
        .sum()
}

fn format_eta(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let m = secs / 60;
    let s = secs % 60;
    if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

fn status_color(status: StepStatus) -> Color {
    match status {
        StepStatus::Pending => FG_SECONDARY,
        StepStatus::Running => ACCENT_CYAN,
        StepStatus::Done => ACCENT_GREEN,
        StepStatus::Warn => ACCENT_AMBER,
        StepStatus::Failed => ACCENT_RED,
        StepStatus::Skipped => FG_SECONDARY,
    }
}

fn centered_rect(percent_width: u16, height: u16, area: Rect) -> Rect {
    let w = (area.width * percent_width / 100).max(28).min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_debug_and_collapses_repetitive_logs() {
        let logs = vec![
            LogEntry {
                timestamp: "12:00:00".into(),
                stage: StageId::EndpointDiscovery,
                level: LogLevel::Debug,
                message: "$ ffuf -u http://t/FUZZ".into(),
            },
            LogEntry {
                timestamp: "12:00:01".into(),
                stage: StageId::EndpointDiscovery,
                level: LogLevel::Error,
                message: "HTTP 403 Forbidden /admin".into(),
            },
            LogEntry {
                timestamp: "12:00:02".into(),
                stage: StageId::EndpointDiscovery,
                level: LogLevel::Error,
                message: "HTTP 403 Forbidden /login".into(),
            },
            LogEntry {
                timestamp: "12:00:03".into(),
                stage: StageId::EndpointDiscovery,
                level: LogLevel::Info,
                message: "Parsed 2 ffuf endpoints".into(),
            },
        ];

        let (hidden_dbg, total) = compact_stage_logs(&logs, StageId::EndpointDiscovery, false);
        assert_eq!(total, 4);
        assert_eq!(hidden_dbg.len(), 2);
        assert_eq!(hidden_dbg[0].count, 2);
        assert_eq!(hidden_dbg[1].message, "Parsed 2 ffuf endpoints");

        let (shown_dbg, _) = compact_stage_logs(&logs, StageId::EndpointDiscovery, true);
        assert_eq!(shown_dbg.len(), 3);
    }

    #[test]
    fn view_tier_cycle_and_debug_toggle_behave_definitively() {
        assert_eq!(ViewTier::Visual.next_cycle(), ViewTier::CompactLog);
        assert_eq!(ViewTier::CompactLog.next_cycle(), ViewTier::RawLog);
        assert_eq!(ViewTier::RawLog.next_cycle(), ViewTier::Visual);

        assert_eq!(ViewTier::Visual.toggle_debug(), ViewTier::RawLog);
        assert_eq!(ViewTier::CompactLog.toggle_debug(), ViewTier::RawLog);
        assert_eq!(ViewTier::RawLog.toggle_debug(), ViewTier::CompactLog);
    }
}
