use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap,
};
use ratatui::Frame;

use crate::model::{
    HistoryRecord, LogEntry, LogLevel, SessionState, StageId, StepStatus, TailscaleState,
    APP_VERSION,
};

pub const BG_NEAR_BLACK: Color = Color::Rgb(30, 30, 30);

const ASCII_LOGO: [&str; 4] = [
    r"  ___  __  ____ _ _ __ _ __ ",
    r" / _ \ \ \/ / _` | '__| '__|",
    r"| | | | >  < (_| | |  | |   ",
    r" \___/ /_/\_\__,_|_|  |_|   ",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenMode {
    TargetInput,
    Dashboard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModalKind {
    None,
    TailscalePrompt,
    SudoPrompt,
    CleanupConfirm,
    ResultsOverlay,
    HistoryOverlay,
}

pub struct UiState<'a> {
    pub screen: ScreenMode,
    pub modal: ModalKind,
    pub session: &'a SessionState,
    pub viewed_stage: StageId,
    pub logs: &'a [LogEntry],
    pub scroll_offset: usize,
    pub auto_scroll: bool,
    pub spinner_frame: usize,
    pub target_input: &'a str,
    pub sudo_input: &'a str,
    pub verify_cursor: usize,
    pub stage_running: bool,
    pub read_only_history: bool,
    pub history_records: &'a [HistoryRecord],
    pub history_cursor: usize,
}

pub fn render(f: &mut Frame, ui: &UiState<'_>) {
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_NEAR_BLACK)), area);

    if ui.screen == ScreenMode::TargetInput {
        render_target_input(f, area, ui.target_input, ui.history_records.len());
        if ui.modal == ModalKind::HistoryOverlay {
            render_history_overlay(f, area, ui.history_records, ui.history_cursor);
        }
        return;
    }

    let status_height = if area.width < 115 { 4 } else { 3 };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(status_height)])
        .split(area);

    if area.width >= 95 {
        // Wide layout: left sidebar (logo + stages) + right main pane
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(34), Constraint::Min(30)])
            .split(root[0]);

        render_left_column(f, body[0], ui);
        render_main_pane(f, body[1], ui);
    } else {
        // Narrow / Command+D split / phone terminal layout: vertical stack
        let top_h = if area.height >= 24 { 5 } else { 3 };
        let body = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(top_h), Constraint::Min(6)])
            .split(root[0]);

        render_compact_header(f, body[0], ui);
        render_main_pane(f, body[1], ui);
    }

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
        ModalKind::ResultsOverlay => render_results_overlay(f, area, ui.session),
        ModalKind::HistoryOverlay => {
            render_history_overlay(f, area, ui.history_records, ui.history_cursor)
        }
    }
}

fn render_target_input(f: &mut Frame, area: Rect, input: &str, history_count: usize) {
    let w_pct = if area.width < 70 { 94 } else { 64 };
    let popup = centered_rect(w_pct, 13, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(format!(" 0xarr v{APP_VERSION} // AWS Lab Target "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .style(Style::default().bg(BG_NEAR_BLACK).fg(Color::White));

    let mut lines = Vec::new();
    if area.height >= 18 {
        for row in ASCII_LOGO {
            lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            )));
        }
    }
    lines.push(Line::from(Span::styled(
        format!("  v{APP_VERSION}  |  Tor-Routed Security Lab"),
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Enter target ALB DNS or IP (http:// optional):",
        Style::default().fg(Color::Gray),
    )));
    lines.push(Line::from(vec![
        Span::styled(" > ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::styled(input, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled("_", Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("[Enter] Start   [h] History ({history_count})   [Esc] Quit"),
        Style::default().fg(Color::DarkGray),
    )));

    let para = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
    f.render_widget(para, popup);
}

fn render_left_column(f: &mut Frame, area: Rect, ui: &UiState<'_>) {
    let show_big_logo = area.height >= 22;
    let logo_h = if show_big_logo { 7 } else { 3 };

    let cols = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(logo_h), Constraint::Min(6)])
        .split(area);

    // Top-left green ASCII logo + version
    let mut logo_lines = Vec::new();
    if show_big_logo {
        for row in ASCII_LOGO {
            logo_lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            )));
        }
        logo_lines.push(Line::from(Span::styled(
            format!("          v{APP_VERSION}"),
            Style::default().fg(Color::DarkGray),
        )));
    } else {
        logo_lines.push(Line::from(vec![
            Span::styled(" 0xarr ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::styled(format!("v{APP_VERSION}"), Style::default().fg(Color::DarkGray)),
        ]));
    }

    let logo_box = Paragraph::new(logo_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .style(Style::default().bg(BG_NEAR_BLACK)),
    );
    f.render_widget(logo_box, cols[0]);

    render_sidebar_stages(f, cols[1], ui);
}

fn render_compact_header(f: &mut Frame, area: Rect, ui: &UiState<'_>) {
    let active = ui.session.stage(ui.session.current_stage);
    let eta = format_eta(remaining_eta_secs(ui.session));
    let mode_tag = if ui.read_only_history { " [READ-ONLY]" } else { "" };

    let mut stage_spans: Vec<Span> = Vec::new();
    for (i, st) in ui.session.stages.iter().enumerate() {
        let g = st.status.glyph(ui.spinner_frame);
        let col = if st.id == ui.viewed_stage {
            Color::Cyan
        } else {
            status_color(st.status)
        };
        stage_spans.push(Span::styled(format!("{}:{} ", i + 1, g), Style::default().fg(col)));
    }

    let lines = vec![
        Line::from(vec![
            Span::styled(" 0xarr ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Span::styled(format!("v{APP_VERSION}{mode_tag}"), Style::default().fg(Color::DarkGray)),
            Span::styled(
                format!(" | {} ({}/{}) | ETA: {eta}", active.id.title(), active.done_count(), active.total_count()),
                Style::default().fg(Color::Cyan),
            ),
        ]),
        Line::from(stage_spans),
    ];

    let header = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .style(Style::default().bg(BG_NEAR_BLACK)),
    );
    f.render_widget(header, area);
}

fn render_sidebar_stages(f: &mut Frame, area: Rect, ui: &UiState<'_>) {
    let items: Vec<ListItem> = ui
        .session
        .stages
        .iter()
        .enumerate()
        .map(|(idx, st)| {
            let glyph = st.status.glyph(ui.spinner_frame);
            let color = status_color(st.status);
            let is_viewed = st.id == ui.viewed_stage;
            let is_current = st.id == ui.session.current_stage;

            let prefix = if is_current { ">" } else { " " };
            let progress = if st.status != StepStatus::Pending || is_current {
                format!(" ({}/{})", st.done_count(), st.total_count())
            } else {
                String::new()
            };

            let style = if is_viewed {
                Style::default()
                    .bg(Color::Rgb(45, 45, 48))
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };

            ListItem::new(Line::from(vec![
                Span::styled(format!("{prefix} "), Style::default().fg(Color::Cyan)),
                Span::styled(format!("{glyph} "), Style::default().fg(color)),
                Span::styled(format!("{}. {}{}", idx + 1, st.id.title(), progress), style),
            ]))
        })
        .collect();

    let active = ui.session.stage(ui.session.current_stage);
    let eta = format_eta(remaining_eta_secs(ui.session));
    let title = format!(
        " Stages ({}/{}) | ETA {eta} ",
        active.done_count(),
        active.total_count()
    );

    let list = List::new(items).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue))
            .style(Style::default().bg(BG_NEAR_BLACK)),
    );

    f.render_widget(list, area);
}

fn render_main_pane(f: &mut Frame, area: Rect, ui: &UiState<'_>) {
    let stage = ui.session.stage(ui.viewed_stage);
    let raw_check_h = if ui.viewed_stage == StageId::ServerSideVerification {
        (ui.session.verification_items.len() as u16) + 2
    } else {
        (stage.steps.len() as u16) + 2
    };
    let max_check_h = (area.height / 2).max(4).min(10);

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
        let rows: Vec<ListItem> = ui
            .session
            .verification_items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let mark = if item.checked { "[x]" } else { "[ ]" };
                let mark_color = if item.checked { Color::Green } else { Color::Yellow };
                let style = if i == ui.verify_cursor {
                    Style::default().bg(Color::Rgb(45, 45, 48)).fg(Color::White)
                } else {
                    Style::default().fg(Color::Gray)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {mark} "), Style::default().fg(mark_color)),
                    Span::styled(item.label.clone(), style),
                ]))
            })
            .collect();

        let list = List::new(rows).block(
            Block::default()
                .title(format!(" Server-Side Verification ([Space] toggle, [Enter] done){ro_tag} "))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .style(Style::default().bg(BG_NEAR_BLACK)),
        );
        f.render_widget(list, chunks[0]);
    } else {
        let step_items: Vec<ListItem> = stage
            .steps
            .iter()
            .map(|s| {
                let glyph = s.status.glyph(ui.spinner_frame);
                let col = status_color(s.status);
                let detail = s
                    .detail
                    .as_ref()
                    .map(|d| format!("  [{d}]"))
                    .unwrap_or_default();
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {glyph} "), Style::default().fg(col)),
                    Span::styled(s.label.clone(), Style::default().fg(Color::White)),
                    Span::styled(detail, Style::default().fg(col)),
                ]))
            })
            .collect();

        let list = List::new(step_items).block(
            Block::default()
                .title(format!(" {} Checklist (Est ~{stage_eta}){ro_tag} ", stage.id.title()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .style(Style::default().bg(BG_NEAR_BLACK)),
        );
        f.render_widget(list, chunks[0]);
    }

    let stage_logs: Vec<&LogEntry> = ui
        .logs
        .iter()
        .filter(|l| l.stage == ui.viewed_stage)
        .collect();

    let inner_height = chunks[1].height.saturating_sub(2) as usize;
    let total = stage_logs.len();
    let max_offset = total.saturating_sub(inner_height);
    let offset = if ui.auto_scroll {
        max_offset
    } else {
        ui.scroll_offset.min(max_offset)
    };

    let visible_lines: Vec<Line> = stage_logs
        .iter()
        .skip(offset)
        .take(inner_height.max(1))
        .map(|entry| {
            let (tag_col, msg_col) = match entry.level {
                LogLevel::Info => (Color::Green, Color::White),
                LogLevel::Warn => (Color::Yellow, Color::Yellow),
                LogLevel::Error => (Color::Red, Color::Red),
                LogLevel::Debug => (Color::Cyan, Color::Gray),
            };
            Line::from(vec![
                Span::styled(format!("{} ", entry.timestamp), Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{} ", entry.level.tag()), Style::default().fg(tag_col)),
                Span::styled(entry.message.clone(), Style::default().fg(msg_col)),
            ])
        })
        .collect();

    let scroll_tag = if ui.auto_scroll {
        "AUTO-SCROLL"
    } else {
        "PAUSED (G to resume)"
    };
    let log_title = format!(" Output ({total} lines) [{scroll_tag}] ");

    let log_para = Paragraph::new(visible_lines)
        .block(
            Block::default()
                .title(log_title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray))
                .style(Style::default().bg(BG_NEAR_BLACK)),
        )
        .wrap(Wrap { trim: false });

    f.render_widget(log_para, chunks[1]);
}

fn render_status_bar(f: &mut Frame, area: Rect, ui: &UiState<'_>, compact: bool) {
    let ts_col = match ui.session.tailscale {
        TailscaleState::Down => Color::Green,
        TailscaleState::Up => Color::Yellow,
        TailscaleState::Unknown => Color::DarkGray,
    };
    let tor_str = ui.session.tor_exit_ip.as_deref().unwrap_or("pending");
    let tor_col = if ui.session.tor_exit_ip.is_some() {
        Color::Green
    } else {
        Color::Yellow
    };

    let mins = ui.session.elapsed_secs / 60;
    let secs = ui.session.elapsed_secs % 60;
    let eta = format_eta(remaining_eta_secs(ui.session));

    let action_hint = if ui.read_only_history {
        "[b/Esc] Back to Live  [Tab] Results  [1-7] Stage  [q] Quit"
    } else if ui.stage_running {
        "[j/k] Scroll  [Tab] Results  [h] History  [1-7] Stage  [q] Quit"
    } else {
        "[Enter/n] Next Stage  [Tab] Results  [h] History  [1-7] Stage  [q] Quit"
    };

    let info_line = Line::from(vec![
        Span::styled(" Target: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            ui.session.base_url(),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | TS: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            ui.session.tailscale.label(),
            Style::default().fg(ts_col).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | Tor: ", Style::default().fg(Color::DarkGray)),
        Span::styled(tor_str, Style::default().fg(tor_col).add_modifier(Modifier::BOLD)),
        Span::styled(format!(" | {mins:02}:{secs:02} (ETA {eta})"), Style::default().fg(Color::DarkGray)),
    ]);

    let lines = if compact {
        vec![
            info_line,
            Line::from(Span::styled(format!(" {action_hint}"), Style::default().fg(Color::Gray))),
        ]
    } else {
        let mut combined = info_line;
        combined.spans.push(Span::styled(" | ", Style::default().fg(Color::DarkGray)));
        combined.spans.push(Span::styled(action_hint, Style::default().fg(Color::Gray)));
        vec![combined]
    };

    let bar = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(if ui.read_only_history { Color::Yellow } else { Color::Blue }))
                .style(Style::default().bg(BG_NEAR_BLACK)),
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
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(hint, Style::default().fg(Color::Gray))),
    ];

    let para = Paragraph::new(text)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .style(Style::default().bg(BG_NEAR_BLACK)),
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
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(Color::Green)),
            Span::styled(masked, Style::default().fg(Color::White)),
            Span::styled("_", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(""),
        Line::from(Span::styled("[Enter] Submit   [Esc] Cancel", Style::default().fg(Color::DarkGray))),
    ];

    let para = Paragraph::new(text).block(
        Block::default()
            .title(" Sudo Authentication ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow))
            .style(Style::default().bg(BG_NEAR_BLACK)),
    );
    f.render_widget(para, popup);
}

fn render_results_overlay(f: &mut Frame, area: Rect, session: &SessionState) {
    let w_pct = if area.width < 90 { 96 } else { 86 };
    let popup = centered_rect(w_pct, area.height.saturating_sub(4).min(28), area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(" Results Summary ([Tab] or [Esc] to close) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .style(Style::default().bg(BG_NEAR_BLACK));
    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let halves = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(inner);

    let ffuf_rows: Vec<Row> = session
        .ffuf_endpoints
        .iter()
        .take(12)
        .map(|ep| {
            let col = if ep.status == 403 {
                Color::Red
            } else if ep.status == 200 {
                Color::Green
            } else {
                Color::Yellow
            };
            Row::new(vec![
                Cell::from(ep.status.to_string()).style(Style::default().fg(col)),
                Cell::from(ep.length.to_string()),
                Cell::from(ep.path.clone()),
            ])
        })
        .collect();

    let ffuf_table = Table::new(
        ffuf_rows,
        [Constraint::Length(8), Constraint::Length(10), Constraint::Min(15)],
    )
    .header(Row::new(["Status", "Length", "Path"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(
        Block::default()
            .title(format!(
                " ffuf Endpoints ({}) | main.js routes ({}) ",
                session.ffuf_endpoints.len(),
                session.main_js_routes.len()
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue)),
    );
    f.render_widget(ffuf_table, halves[0]);

    let nuclei_rows: Vec<Row> = session
        .nuclei_findings
        .iter()
        .take(12)
        .map(|nf| {
            let col = match nf.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => Color::Red,
                "medium" => Color::Yellow,
                _ => Color::Green,
            };
            Row::new(vec![
                Cell::from(nf.severity.clone()).style(Style::default().fg(col)),
                Cell::from(nf.template_id.clone()),
                Cell::from(nf.matched_at.clone()),
            ])
        })
        .collect();

    let nuclei_table = Table::new(
        nuclei_rows,
        [Constraint::Length(10), Constraint::Length(24), Constraint::Min(15)],
    )
    .header(Row::new(["Severity", "Template", "Matched At"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
    .block(
        Block::default()
            .title(format!(" Nuclei Findings ({}) ", session.nuclei_findings.len()))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Blue)),
    );
    f.render_widget(nuclei_table, halves[1]);
}

fn render_history_overlay(
    f: &mut Frame,
    area: Rect,
    records: &[HistoryRecord],
    cursor: usize,
) {
    let w_pct = if area.width < 95 { 96 } else { 88 };
    let popup = centered_rect(w_pct, area.height.saturating_sub(4).min(24), area);
    f.render_widget(Clear, popup);

    let rows: Vec<Row> = records
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let s = &rec.session;
            let row_style = if i == cursor {
                Style::default().bg(Color::Rgb(45, 45, 48)).fg(Color::White)
            } else {
                Style::default().fg(Color::Gray)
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
            .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    )
    .block(
        Block::default()
            .title(" Scan History (Read-Only) | [j/k] Select  [Enter] Open  [Esc] Close ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .style(Style::default().bg(BG_NEAR_BLACK)),
    );

    f.render_widget(table, popup);
}

fn remaining_eta_secs(session: &SessionState) -> u64 {
    session
        .stages
        .iter()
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
        StepStatus::Pending => Color::DarkGray,
        StepStatus::Running => Color::Cyan,
        StepStatus::Done => Color::Green,
        StepStatus::Warn => Color::Yellow,
        StepStatus::Failed => Color::Red,
        StepStatus::Skipped => Color::DarkGray,
    }
}

fn centered_rect(percent_width: u16, height: u16, area: Rect) -> Rect {
    let w = (area.width * percent_width / 100).max(28).min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}
