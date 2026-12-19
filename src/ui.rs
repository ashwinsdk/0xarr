use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, List, ListItem, Paragraph, Row, Table, Wrap};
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
    QuitCleanupConfirm,
    SavePathPrompt,
    HistoryOverlay,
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
    pub scan_dir_input: &'a str,
    pub input_focus: usize,
    pub sudo_input: &'a str,
    pub save_path_input: &'a str,
    pub results_scroll: usize,
    pub save_notice: Option<&'a str>,
    pub verify_cursor: usize,
    pub stage_running: bool,
    pub read_only_history: bool,
    pub history_records: &'a [HistoryRecord],
    pub history_cursor: usize,
}

pub fn render(f: &mut Frame, ui: &UiState<'_>) -> UiHitboxes {
    let mut hb = UiHitboxes::default();
    let area = f.area();
    f.render_widget(Block::default().style(Style::default().bg(BG_NEAR_BLACK)), area);

    if ui.screen == ScreenMode::TargetInput {
        render_target_input(
            f,
            area,
            ui.target_input,
            ui.scan_dir_input,
            ui.input_focus,
            ui.history_records.len(),
            &mut hb,
        );
        if ui.modal == ModalKind::HistoryOverlay {
            render_history_overlay(f, area, ui.history_records, ui.history_cursor, &mut hb);
        }
        return hb;
    }

    let status_height = if area.width < 115 { 4 } else { 3 };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(status_height)])
        .split(area);

    if area.width >= 95 {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(34), Constraint::Min(30)])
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
            "Run Cleanup (clear history/logs, restore Tailscale) before quitting?",
            "[y] Run Cleanup & Quit   [n] Quit without Cleanup   [Esc] Stay",
        ),
        ModalKind::SavePathPrompt => render_save_path_modal(f, area, ui.save_path_input),
        ModalKind::HistoryOverlay => {
            render_history_overlay(f, area, ui.history_records, ui.history_cursor, &mut hb)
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

fn render_target_input(
    f: &mut Frame,
    area: Rect,
    target_input: &str,
    scan_dir_input: &str,
    input_focus: usize,
    history_count: usize,
    hb: &mut UiHitboxes,
) {
    let w_pct = if area.width < 70 { 94 } else { 72 };
    let popup = centered_rect(w_pct, 18, area);
    f.render_widget(Clear, popup);

    let block = Block::default()
        .title(format!(" 0xarr v{APP_VERSION} // AWS Lab Target "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .style(Style::default().bg(BG_NEAR_BLACK).fg(Color::White));

    let inner = block.inner(popup);
    f.render_widget(block, popup);

    let max_input_w = inner.width.saturating_sub(6) as usize;
    let visible_target = tail_slice(target_input, max_input_w.max(10));
    let visible_dir = tail_slice(scan_dir_input, max_input_w.max(10));

    let mut lines = Vec::new();
    let mut logo_rows = 0u16;
    if area.height >= 20 {
        for row in ASCII_LOGO {
            lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            )));
            logo_rows += 1;
        }
    }
    lines.push(Line::from(Span::styled(
        format!("  v{APP_VERSION}  |  Tor-Routed Security Lab"),
        Style::default().fg(Color::DarkGray),
    )));
    lines.push(Line::from(""));

    let target_row_y = inner.y + logo_rows + 2;
    hb.target_field = Some(Rect::new(inner.x, target_row_y, inner.width, 2));

    let t_label_col = if input_focus == 0 { Color::Cyan } else { Color::Gray };
    lines.push(Line::from(Span::styled(
        "1. Target URL / Host (http://, https://, or bare host):",
        Style::default().fg(t_label_col),
    )));
    lines.push(Line::from(vec![
        Span::styled(
            if input_focus == 0 { " > " } else { "   " },
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(visible_target, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        Span::styled(if input_focus == 0 { "_" } else { "" }, Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(""));

    let dir_row_y = target_row_y + 3;
    hb.scan_dir_field = Some(Rect::new(inner.x, dir_row_y, inner.width, 2));

    let d_label_col = if input_focus == 1 { Color::Cyan } else { Color::Gray };
    lines.push(Line::from(Span::styled(
        "2. Scan Output Directory (unique per URL/run):",
        Style::default().fg(d_label_col),
    )));
    lines.push(Line::from(vec![
        Span::styled(
            if input_focus == 1 { " > " } else { "   " },
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
        Span::styled(visible_dir, Style::default().fg(Color::White)),
        Span::styled(if input_focus == 1 { "_" } else { "" }, Style::default().fg(Color::Cyan)),
    ]));
    lines.push(Line::from(""));

    let btn_y = dir_row_y + 3;
    let third = (inner.width / 3).max(8);
    hb.btn_start = Some(Rect::new(inner.x, btn_y, third, 1));
    hb.btn_history = Some(Rect::new(inner.x + third, btn_y, third, 1));
    hb.btn_quit = Some(Rect::new(inner.x + third * 2, btn_y, inner.width.saturating_sub(third * 2), 1));

    lines.push(Line::from(vec![
        Span::styled("[Enter] Start  ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::styled("[Tab] Switch  ", Style::default().fg(Color::DarkGray)),
        Span::styled("[Ctrl+U] Clear  ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("[Ctrl+H] History ({history_count})  "),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled("[Esc] Quit", Style::default().fg(Color::Red)),
    ]));

    let para = Paragraph::new(lines).wrap(Wrap { trim: false });
    f.render_widget(para, inner);
}

fn render_left_column(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let show_big_logo = area.height >= 22;
    let logo_h = if show_big_logo { 7 } else { 3 };

    let cols = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(logo_h), Constraint::Min(6)])
        .split(area);

    let mut logo_lines = Vec::new();
    if show_big_logo {
        for row in ASCII_LOGO {
            logo_lines.push(Line::from(Span::styled(
                row,
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            )));
        }
        logo_lines.push(Line::from(Span::styled(
            format!("           v{APP_VERSION}"),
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

    render_sidebar_stages(f, cols[1], ui, hb);
}

fn render_compact_header(f: &mut Frame, area: Rect, ui: &UiState<'_>, hb: &mut UiHitboxes) {
    let active = ui.session.stage(ui.session.current_stage);
    let eta = format_eta(remaining_eta_secs(ui.session));
    let mode_tag = if ui.read_only_history { " [READ-ONLY]" } else { "" };

    let mut stage_spans: Vec<Span> = Vec::new();
    let mut x_cursor = area.x + 1;
    for (i, st_id) in StageId::SIDEBAR.iter().enumerate() {
        let st = ui.session.stage(*st_id);
        let g = st.status.glyph(ui.spinner_frame);
        let col = if st.id == ui.viewed_stage {
            Color::Cyan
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
            let mark_color = if item.checked { Color::Green } else { Color::Yellow };
            let style = if i == ui.verify_cursor {
                Style::default().bg(Color::Rgb(45, 45, 48)).fg(Color::White)
            } else {
                Style::default().fg(Color::Gray)
            };
            rows.push(ListItem::new(Line::from(vec![
                Span::styled(format!(" {mark} "), Style::default().fg(mark_color)),
                Span::styled(item.label.clone(), style),
            ])));
            rows.push(ListItem::new(Line::from(Span::styled(
                format!("     {}", item.detail),
                Style::default().fg(Color::DarkGray),
            ))));
        }

        let list = List::new(rows).block(
            Block::default()
                .title(format!(" Server-Side Verification ([Space]/Click toggle, [Enter] -> Cleanup){ro_tag} "))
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
                Span::styled(sanitize_for_tui(&entry.message), Style::default().fg(msg_col)),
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

fn render_results_pane(
    f: &mut Frame,
    area: Rect,
    session: &SessionState,
    scroll: usize,
    save_notice: Option<&str>,
) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(vec![
        Span::styled(" Target   : ", Style::default().fg(Color::DarkGray)),
        Span::styled(session.base_url(), Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
    ]));
    lines.push(Line::from(vec![
        Span::styled(" Tor Exit : ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            session.tor_exit_ip.as_deref().unwrap_or("none"),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        ),
        Span::styled("   |   Elapsed: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            format!("{}m {:02}s", session.elapsed_secs / 60, session.elapsed_secs % 60),
            Style::default().fg(Color::White),
        ),
    ]));
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        "── 1. RECON SUMMARY ──────────────────────────────────────────",
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
    )));
    if session.recon_summary.is_empty() {
        lines.push(Line::from(Span::styled("   No recon output recorded.", Style::default().fg(Color::DarkGray))));
    } else {
        for r in &session.recon_summary {
            lines.push(Line::from(Span::styled(format!("   {r}"), Style::default().fg(Color::White))));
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
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
    )));
    if waf_403_count > 0 {
        lines.push(Line::from(Span::styled(
            format!("   [403] WAF blocked {waf_403_count} fuzzed paths (grouped)"),
            Style::default().fg(Color::Red),
        )));
    }
    if interesting_eps.is_empty() && waf_403_count == 0 {
        lines.push(Line::from(Span::styled("   No endpoints discovered.", Style::default().fg(Color::DarkGray))));
    } else {
        for ep in interesting_eps.iter().take(25) {
            let col = if ep.status == 200 { Color::Green } else { Color::Yellow };
            lines.push(Line::from(vec![
                Span::styled(format!("   [{}] ", ep.status), Style::default().fg(col)),
                Span::styled(format!("{:<8} ", ep.length), Style::default().fg(Color::DarkGray)),
                Span::styled(ep.path.clone(), Style::default().fg(Color::White)),
            ]));
        }
    }
    for route in session.main_js_routes.iter().take(15) {
        lines.push(Line::from(Span::styled(format!("   [JS] {route}"), Style::default().fg(Color::Cyan))));
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        format!("── 3. VULNERABILITY FINDINGS ({} via Nuclei) ──────────────────", session.nuclei_findings.len()),
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
    )));
    if session.nuclei_findings.is_empty() {
        lines.push(Line::from(Span::styled("   No Nuclei findings recorded.", Style::default().fg(Color::DarkGray))));
    } else {
        for nf in &session.nuclei_findings {
            let col = match nf.severity.to_ascii_lowercase().as_str() {
                "critical" | "high" => Color::Red,
                "medium" => Color::Yellow,
                _ => Color::Green,
            };
            lines.push(Line::from(vec![
                Span::styled(format!("   [{}] ", nf.severity.to_uppercase()), Style::default().fg(col)),
                Span::styled(format!("{} -> ", nf.template_id), Style::default().fg(Color::White)),
                Span::styled(nf.matched_at.clone(), Style::default().fg(Color::Cyan)),
            ]));
        }
    }
    lines.push(Line::from(""));

    lines.push(Line::from(Span::styled(
        "── 4. MANUAL PROBES & WAF CHECKS ─────────────────────────────",
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
    )));
    if session.manual_findings.is_empty() {
        lines.push(Line::from(Span::styled("   No manual probe notes recorded.", Style::default().fg(Color::DarkGray))));
    } else {
        for mf in &session.manual_findings {
            let col = if mf.contains("403") { Color::Red } else { Color::White };
            lines.push(Line::from(Span::styled(format!("   {mf}"), Style::default().fg(col))));
        }
    }

    if let Some(notice) = save_notice {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("   {notice}"),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
        )));
    }

    let block = Block::default()
        .title(" Scan Results Summary ([Tab] Back to Stage Logs) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .style(Style::default().bg(BG_NEAR_BLACK));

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
                " Save result.md to {}/result.md? [y] Yes  [p] Custom path  [j/k/Wheel] Scroll  [Tab] Logs",
                session.scan_dir
            ),
            Style::default().fg(Color::Yellow),
        ))),
        chunks[1],
    );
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
        "[b/Esc] Back to Live  [Tab] Results  [1-5] Stage  [q] Quit"
    } else if ui.stage_running {
        "[j/k/Wheel] Scroll  [Tab] Results  [h] History  [1-5] Stage  [q] Stop/Quit"
    } else {
        "[Tab] Results  [h] History  [1-5] Stage  [q] Cleanup/Quit"
    };

    let info_line = Line::from(vec![
        Span::styled(" Target: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            tail_slice(&ui.session.base_url(), 38),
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

fn render_save_path_modal(f: &mut Frame, area: Rect, input: &str) {
    let w_pct = if area.width < 80 { 94 } else { 70 };
    let popup = centered_rect(w_pct, 9, area);
    f.render_widget(Clear, popup);

    let max_w = popup.width.saturating_sub(8) as usize;
    let visible = tail_slice(input, max_w.max(10));

    let text = vec![
        Line::from(Span::styled(
            "Save clean Markdown report (result.md) to path:",
            Style::default().fg(Color::Cyan),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(" > ", Style::default().fg(Color::Green)),
            Span::styled(visible, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            Span::styled("_", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[Enter] Save   [Ctrl+U] Clear   [Esc] Cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    let para = Paragraph::new(text).block(
        Block::default()
            .title(" Save Scan Report ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .style(Style::default().bg(BG_NEAR_BLACK)),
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
            .title(" Scan History (Read-Only) | [j/k/Click] Select  [Enter] Open  [Esc] Close ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green))
            .style(Style::default().bg(BG_NEAR_BLACK)),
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
