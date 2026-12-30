//! Bounded presentation with escaping before terminal widgets receive text.

use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

use darkaegis_behavior::profile_network_connections;
use darkaegis_events::{AlertSeverity, SecurityAlert};
use darkaegis_features::{
    FeatureEvidence, FeatureObservation, FeatureUnavailableReason, NORMALIZED_FEATURE_SCALE,
    ProcessFeatureName,
};
use darkaegis_protocol::{AlertDetailResponse, FaultEvidenceResponse, RecentAlertSummary};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    symbols::border,
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};

use super::model::{App, DetailSection, FeatureDisplay, View};
use crate::{rarity_context, timestamp};

const MAX_LINES: usize = 512;
const MAX_FIELD_CHARS: usize = 1024;
const BACKGROUND: Color = Color::Rgb(2, 6, 9);
const PANEL: Color = Color::Rgb(7, 16, 22);
const TEXT: Color = Color::Rgb(220, 231, 235);
const SELECTED: Color = Color::Rgb(16, 55, 73);
const ACCENT: Color = Color::Rgb(0, 201, 242);
const MUTED: Color = Color::Rgb(141, 160, 168);
const FRESH: Color = Color::Rgb(59, 214, 159);
const CAUTION: Color = Color::Rgb(255, 191, 77);
const FAILURE: Color = Color::Rgb(255, 92, 109);
const CRITICAL_BACKGROUND: Color = Color::Rgb(151, 30, 48);

// Keep semantic roles separate from terminal colors.
#[derive(Clone, Copy)]
enum Tone {
    Accent,
    Muted,
    Fresh,
    Caution,
    Failure,
}

fn tone(role: Tone, colors: bool) -> Style {
    if !colors {
        return Style::default();
    }
    Style::default().fg(match role {
        Tone::Accent => ACCENT,
        Tone::Muted => MUTED,
        Tone::Fresh => FRESH,
        Tone::Caution => CAUTION,
        Tone::Failure => FAILURE,
    })
}

fn base_style(colors: bool) -> Style {
    if colors {
        Style::default().fg(TEXT).bg(BACKGROUND)
    } else {
        Style::default()
    }
}

fn panel_style(colors: bool) -> Style {
    if colors {
        Style::default().fg(TEXT).bg(PANEL)
    } else {
        Style::default()
    }
}

fn selected_style(colors: bool) -> Style {
    if colors {
        Style::default()
            .fg(TEXT)
            .bg(SELECTED)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().add_modifier(Modifier::REVERSED)
    }
}

fn severity_style(severity: AlertSeverity, colors: bool) -> Style {
    if severity == AlertSeverity::Critical {
        return if colors {
            Style::default()
                .fg(TEXT)
                .bg(CRITICAL_BACKGROUND)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        };
    }
    let role = match severity {
        AlertSeverity::Informational => Tone::Muted,
        AlertSeverity::Low => Tone::Accent,
        AlertSeverity::Medium => Tone::Caution,
        AlertSeverity::High | AlertSeverity::Critical => Tone::Failure,
    };
    tone(role, colors).add_modifier(Modifier::BOLD)
}

fn short_severity(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Informational => "INFO",
        AlertSeverity::Low => "LOW",
        AlertSeverity::Medium => "MED",
        AlertSeverity::High => "HIGH",
        AlertSeverity::Critical => "CRITICAL",
    }
}

fn age_at(observed_unix_ms: u64, now_unix_ms: u64) -> String {
    let Some(elapsed_ms) = now_unix_ms.checked_sub(observed_unix_ms) else {
        return "timestamp ahead of local clock".to_owned();
    };
    let seconds = elapsed_ms / 1_000;
    match seconds {
        0..=59 => format!("{seconds}s ago"),
        60..=3_599 => format!("{}m ago", seconds / 60),
        3_600..=86_399 => format!("{}h ago", seconds / 3_600),
        _ => format!("{}d ago", seconds / 86_400),
    }
}

fn observed_age(observed_unix_ms: u64) -> String {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return "local clock unavailable".to_owned();
    };
    let Ok(now_ms) = u64::try_from(duration.as_millis()) else {
        return "local clock unavailable".to_owned();
    };
    age_at(observed_unix_ms, now_ms)
}

fn alert_scope_line(app: &App, width: u16) -> String {
    let source = match app.source {
        super::model::AlertSource::Summaries => "summary",
        super::model::AlertSource::Stored => "stored",
    };
    let severity = app.severity.map_or("ALL", short_severity);
    let process = app.process.as_ref().map_or_else(
        || "PID:any".to_owned(),
        |identity| format!("PID:{}", identity.pid),
    );
    let (prefix, suffix) = if width < 70 {
        (
            format!("{source} sev:{severity} rule:"),
            format!(" {process}"),
        )
    } else {
        (
            format!("{source} | sev:{severity} | rule:"),
            format!(" | {process}"),
        )
    };
    let rule = safe(app.rule.as_deref().unwrap_or("any"));
    let space = usize::from(width).saturating_sub(prefix.chars().count() + suffix.chars().count());
    let mut visible_rule = rule.chars().take(space).collect::<String>();
    if rule.chars().count() > space && !visible_rule.is_empty() {
        visible_rule.pop();
        visible_rule.push('…');
    }
    format!("{prefix}{visible_rule}{suffix}")
}

fn alert_page_line(app: &App, width: u16) -> String {
    let page = app.back.len() + 1;
    let total = app.alerts.as_ref().map_or(0, |page| page.rows.len());
    let selected = if total == 0 {
        0
    } else {
        app.selected.min(total - 1) + 1
    };
    let newer = if app.back.is_empty() { "no" } else { "yes" };
    let older = app
        .alerts
        .as_ref()
        .map_or("?", |page| if page.next.is_some() { "yes" } else { "no" });
    if width < 70 {
        let order = match app.order {
            super::model::AlertOrder::Newest => "newest",
            super::model::AlertOrder::Oldest => "oldest",
            super::model::AlertOrder::SeverityHigh => "sev high",
            super::model::AlertOrder::SeverityLow => "sev low",
            super::model::AlertOrder::RiskHigh => "risk high",
            super::model::AlertOrder::RiskLow => "risk low",
        };
        format!("P{page} {selected}/{total} n:{older} p:{newer} sort:{order}")
    } else {
        format!(
            "n/p · P{page} row {selected}/{total} newer:{newer} older:{older} · sort:{} (page only)",
            app.order.label()
        )
    }
}

fn alert_footer(app: &App, width: u16) -> String {
    let actions = if width < 70 {
        "Enter detail · B follow-ups · w activity"
    } else if width < 96 {
        "Enter detail · B follow-ups · w activity · s severity · m history · ?"
    } else {
        "Enter detail · B follow-ups · w activity · g related · i features · s severity · / rule · m history"
    };
    format!("{actions}\n{}", alert_page_line(app, width))
}

fn process_page_line(app: &App, width: u16) -> String {
    let offset = app
        .processes
        .as_ref()
        .map_or(usize::try_from(app.process_offset).unwrap_or(0), |page| {
            page.page.offset
        });
    let total = app
        .processes
        .as_ref()
        .map_or(0, |page| page.page.nodes.len());
    let selected = if total == 0 {
        0
    } else {
        app.selected.min(total - 1) + 1
    };
    let page_number = offset / usize::from(super::model::PROCESS_PAGE_SIZE) + 1;
    let previous = if offset == 0 { "no" } else { "yes" };
    let next = app.processes.as_ref().map_or("?", |page| {
        if page.page.next_offset.is_some() {
            "yes"
        } else {
            "no"
        }
    });
    if width < 70 {
        format!("P{page_number} {selected}/{total} n:{next} p:{previous} · observed")
    } else {
        format!(
            "n/p · P{page_number} row {selected}/{total} · prev:{previous} next:{next} · observed graph only"
        )
    }
}

fn process_footer(app: &App, width: u16) -> String {
    let actions = if width < 70 {
        "↑↓ Enter alerts · w activity · n/p · ? help"
    } else {
        "↑↓ select · Enter alerts · w activity · i features · a ancestry · ? help"
    };
    format!("{actions}\n{}", process_page_line(app, width))
}

pub(super) fn safe(value: &str) -> String {
    let mut text = String::new();
    for (index, c) in value.chars().enumerate() {
        if index >= MAX_FIELD_CHARS {
            text.push_str(" [display truncated]");
            break;
        }
        if c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}')
        {
            text.extend(c.escape_default());
        } else {
            text.push(c);
        }
    }
    text
}

fn block(title: &str, colors: bool) -> Block<'_> {
    Block::default()
        .style(panel_style(colors))
        .title(title)
        .title_style(tone(Tone::Accent, colors).add_modifier(Modifier::BOLD))
        .borders(Borders::ALL)
        .border_style(tone(Tone::Muted, colors))
        .border_set(border::ROUNDED)
}

fn styled_line(value: String, colors: bool) -> Line<'static> {
    if colors {
        for (label, color) in [("User:", ACCENT), ("Group:", Color::Rgb(188, 178, 223))] {
            if let Some(rest) = value.strip_prefix(label) {
                return Line::from(vec![
                    Span::styled(label, Style::default().fg(color)),
                    Span::raw(rest.to_owned()),
                ]);
            }
        }
    }

    if !colors {
        return Line::from(value);
    }
    if value.trim_start().starts_with("SUBJECT  PID ")
        || value.trim_start().starts_with("ANCESTOR ")
        || FeatureGroup::ALL.iter().any(|group| {
            value
                .strip_prefix(group.label())
                .is_some_and(|rest| rest.starts_with(" ("))
        })
        || matches!(
            value.as_str(),
            "PROCESS"
                | "ALERT ASSESSMENT"
                | "WHAT THE RULE LINKED"
                | "AUDIT REFERENCES"
                | "PROCESS, ARGUMENTS & RISK"
                | "WHY FLAGGED"
                | "EVIDENCE STATUS"
                | "RETAINED FAULT PROJECTION"
                | "KNOWN FEATURES"
                | "UNAVAILABLE FEATURES"
                | "ESTABLISHED VALUES"
                | "NOT ESTABLISHED"
                | "OVERVIEW"
                | "ALERTS"
                | "PROCESSES"
                | "SAFETY AND PRIVACY"
                | "CAPTURE & PRIVACY — daemon-reported effective state"
                | "EFFECTIVE COLLECTION"
                | "LOCAL RETENTION"
                | "DISCLOSURE & LIMITS"
                | "RETENTION AND REPORTED PRIVACY STATE"
                | "ALERT PRIORITY — retained detector findings, not unread incidents"
                | "COLLECTION AND DETECTION (counters are cumulative)"
        )
    {
        return Line::from(Span::styled(
            value,
            tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
        ));
    }
    if value.starts_with("ATTENTION:") || value.starts_with("Evidence references ONLY") {
        return Line::from(Span::styled(value, tone(Tone::Caution, colors)));
    }
    for (prefix, severity) in [
        ("[c] CRITICAL", AlertSeverity::Critical),
        ("[h] HIGH", AlertSeverity::High),
        ("[m] MEDIUM", AlertSeverity::Medium),
        ("[l] LOW", AlertSeverity::Low),
        ("[i] INFO", AlertSeverity::Informational),
    ] {
        if let Some(rest) = value.strip_prefix(prefix) {
            let empty = rest.split_whitespace().next() == Some("0");
            return Line::from(vec![
                Span::styled(
                    prefix.to_owned(),
                    if empty {
                        tone(Tone::Muted, colors)
                    } else {
                        severity_style(severity, colors)
                    },
                ),
                Span::raw(rest.to_owned()),
            ]);
        }
    }
    if value.starts_with("UNAVAILABLE / STALE:") {
        return Line::from(Span::styled(value, tone(Tone::Failure, colors)));
    }
    if value.starts_with("DISPLAY LIMIT:") {
        return Line::from(Span::styled(value, tone(Tone::Caution, colors)));
    }
    if value.starts_with("EXEC-TIME ARGUMENTS (sensitive,") {
        return Line::from(Span::styled(value, tone(Tone::Caution, colors)));
    }
    if let Some((rule, advisory)) = value.split_once(" | advisory ") {
        if rule.starts_with("  Rule score ") {
            let (score, rest) = advisory.split_once(' ').unwrap_or((advisory, ""));
            let risk = score
                .strip_suffix("/100")
                .and_then(|number| number.parse::<u8>().ok());
            if let Some(risk) = risk.filter(|risk| *risk <= 100) {
                let role = if risk >= 75 {
                    Tone::Failure
                } else if risk >= 50 {
                    Tone::Caution
                } else {
                    Tone::Accent
                };
                return Line::from(vec![
                    Span::styled(rule.to_owned(), tone(Tone::Muted, colors)),
                    Span::styled(" | advisory ", tone(Tone::Accent, colors)),
                    Span::styled(
                        score.to_owned(),
                        tone(role, colors).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(" {rest}")),
                ]);
            }
        }
    }
    if value.starts_with("  No advisory score:") {
        return Line::from(Span::styled(value, tone(Tone::Caution, colors)));
    }
    if value.starts_with("  No ML advisory result attached or retained.") {
        return Line::from(Span::styled(value, tone(Tone::Muted, colors)));
    }
    if let Some((pid, tail)) = value
        .strip_prefix("PID ")
        .and_then(|rest| rest.split_once(" | "))
        .filter(|(pid, _)| pid.chars().all(|character| character.is_ascii_digit()))
    {
        return Line::from(vec![
            Span::styled("PID ", tone(Tone::Accent, colors)),
            Span::styled(
                pid.to_owned(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" | {tail}"), tone(Tone::Muted, colors)),
        ]);
    }
    if let Some(rest) = value.strip_prefix("Severity ") {
        for severity in [
            AlertSeverity::Critical,
            AlertSeverity::High,
            AlertSeverity::Medium,
            AlertSeverity::Low,
            AlertSeverity::Informational,
        ] {
            let label = severity.to_string();
            if let Some(tail) = rest
                .strip_prefix(&label)
                .filter(|tail| tail.is_empty() || tail.starts_with(' ') || tail.starts_with('|'))
            {
                let mut spans = vec![Span::styled(
                    format!("Severity {label}"),
                    severity_style(severity, colors),
                )];
                if let Some((before_risk, risk)) = tail.split_once(" | risk ") {
                    spans.push(Span::raw(before_risk.to_owned()));
                    spans.push(Span::styled(
                        format!(" | risk {risk}"),
                        tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                    ));
                } else {
                    spans.push(Span::raw(tail.to_owned()));
                }
                return Line::from(spans);
            }
        }
    }
    if let Some((label, rest)) = value.split_once(':').filter(|(label, _)| {
        !label.is_empty()
            && label.len() <= 42
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '/'))
    }) {
        return Line::from(vec![
            Span::styled(format!("{label}:"), tone(Tone::Accent, colors)),
            Span::raw(rest.to_owned()),
        ]);
    }
    Line::from(value)
}

fn styled_footer(value: &str, colors: bool) -> Vec<Line<'static>> {
    value
        .lines()
        .map(|line| {
            Line::from(
                line.split_inclusive(' ')
                    .map(|piece| {
                        let word = piece.trim();
                        let shortcut = matches!(
                            word,
                            "↑↓" | "Enter"
                                | "Esc"
                                | "PgDn"
                                | "Tab"
                                | "n/p"
                                | "[ / ]"
                                | "[/]"
                                | "0"
                                | "?"
                                | "q"
                                | "r"
                                | "s"
                                | "o"
                                | "m"
                                | "c"
                                | "g"
                                | "i"
                                | "a"
                                | "f"
                                | "d"
                                | "p"
                                | "/"
                        );
                        if shortcut && colors {
                            Span::styled(
                                piece.to_owned(),
                                tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                            )
                        } else {
                            Span::raw(piece.to_owned())
                        }
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ScrollCue {
    first: usize,
    last: usize,
    total: usize,
    max_scroll: u16,
}

impl ScrollCue {
    fn label(self, compact: bool) -> String {
        if self.total == 0 {
            return "No content".to_owned();
        }
        let range = if compact {
            format!("{}–{}/{}", self.first, self.last, self.total)
        } else {
            format!("lines {}–{}/{}", self.first, self.last, self.total)
        };
        let position = if self.last >= self.total {
            "end"
        } else if self.first <= 1 {
            "more below"
        } else {
            "more above & below"
        };
        format!("{range} · {position}")
    }
}

fn text(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    lines: Vec<String>,
    scroll: u16,
    colors: bool,
) -> ScrollCue {
    let content = visible_lines(lines)
        .into_iter()
        .map(|line| styled_line(line, colors))
        .collect::<Vec<_>>();
    let inner_width = area.width.saturating_sub(2);
    let visible = usize::from(area.height.saturating_sub(2));
    let total = Paragraph::new(content.clone())
        .wrap(Wrap { trim: false })
        .line_count(inner_width);
    let max_scroll = total.saturating_sub(visible).min(usize::from(u16::MAX));
    let effective_scroll = usize::from(scroll).min(max_scroll);
    let cue = ScrollCue {
        first: if total == 0 { 0 } else { effective_scroll + 1 },
        last: (effective_scroll + visible).min(total),
        total,
        max_scroll: u16::try_from(max_scroll).unwrap_or(u16::MAX),
    };
    frame.render_widget(
        Paragraph::new(content)
            .block(block(title, colors))
            .wrap(Wrap { trim: false })
            .scroll((u16::try_from(effective_scroll).unwrap_or(u16::MAX), 0)),
        area,
    );
    cue
}

fn visible_lines(mut lines: Vec<String>) -> Vec<String> {
    if lines.len() > MAX_LINES {
        let total = lines.len();
        lines.truncate(MAX_LINES - 1);
        lines.push(format!(
            "DISPLAY LIMIT: showing {} of {total} source lines; this view is incomplete.",
            MAX_LINES - 1
        ));
    }
    lines
}

fn view_name(app: &App) -> &'static str {
    if app.view == View::Alerts && app.detail_id.is_some() {
        return "Investigation";
    }
    match app.view {
        View::Overview => "Overview",
        View::Defense => "Defense",
        View::Alerts => "Alerts",
        View::Processes => "Processes",
        View::Health => "Health",
    }
}

fn side_navigation(frame: &mut Frame, area: Rect, app: &App, colors: bool) {
    let mut lines = vec![
        Line::from(Span::styled(
            "  DarkAegis",
            tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled("  LOCAL CONSOLE", tone(Tone::Muted, colors))),
        Line::default(),
    ];
    for (view, label) in [
        (View::Overview, "1  Overview"),
        (View::Defense, "5  Defense"),
        (View::Alerts, "2  Alerts"),
        (View::Processes, "3  Processes"),
        (View::Health, "4  Health"),
    ] {
        let selected = !app.hunt.visible && view == app.view;
        let style = if selected {
            selected_style(colors)
        } else {
            tone(Tone::Muted, colors)
        };
        lines.push(Line::from(Span::styled(format!("  {label:<19}"), style)));
    }
    lines.extend([
        Line::from(Span::styled(
            "  6  Hunt",
            if app.hunt.visible {
                selected_style(colors)
            } else {
                tone(Tone::Muted, colors)
            },
        )),
        Line::default(),
        Line::from(Span::styled("  LOCAL ONLY", tone(Tone::Accent, colors))),
        Line::from("  Read-only local IPC"),
        Line::default(),
        Line::from(Span::styled("  ? help   q quit", tone(Tone::Muted, colors))),
    ]);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .style(panel_style(colors))
                .borders(Borders::RIGHT)
                .border_style(tone(Tone::Muted, colors)),
        ),
        area,
    );
}

fn metric_card(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: String,
    note: String,
    colors: bool,
) {
    let title = Line::from(Span::styled(label.to_owned(), tone(Tone::Muted, colors)));
    let value = Line::from(Span::styled(
        value,
        tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
    ));
    frame.render_widget(
        Paragraph::new(vec![title, value, Line::from(note)])
            .block(block("", colors))
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn overview_view(frame: &mut Frame, area: Rect, app: &App, colors: bool) -> ScrollCue {
    if area.width < 72 || area.height < 15 || app.status_details || app.status_privacy {
        return text(
            frame,
            area,
            if app.status_privacy {
                "Capture & privacy"
            } else if app.status_details {
                "Detailed agent status"
            } else {
                "Host overview"
            },
            overview(app),
            app.scroll,
            colors,
        );
    }
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(1)])
        .split(area);
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(sections[0]);
    let agent = app.status.as_ref().map_or_else(
        || "Unknown".to_owned(),
        |status| format!("{:?}", status.state),
    );
    let agent_note = app.status.as_ref().map_or_else(
        || "Awaiting local status".to_owned(),
        |status| format!("PID {} · uptime {}s", status.pid, status.uptime_seconds),
    );
    metric_card(frame, cards[0], "Local agent", agent, agent_note, colors);
    let alerts = app
        .priority
        .as_ref()
        .and_then(|priority| {
            let mut total = 0u64;
            for level in ["critical", "high"] {
                let band = priority
                    .bands
                    .iter()
                    .find(|band| band.severity.to_string().eq_ignore_ascii_case(level))?;
                total = total.saturating_add(band.count);
            }
            Some(total.to_string())
        })
        .unwrap_or_else(|| "Unknown".to_owned());
    metric_card(
        frame,
        cards[1],
        "High + critical",
        alerts,
        "Retained findings".to_owned(),
        colors,
    );
    let issues = app
        .status
        .as_ref()
        .and_then(|status| super::overview::reported_issue_count(status))
        .map_or_else(|| "Unknown".to_owned(), |count| count.to_string());
    metric_card(
        frame,
        cards[2],
        "Reported issues",
        issues,
        "Cumulative indicators".to_owned(),
        colors,
    );
    text(
        frame,
        sections[1],
        "Collection and alert priority",
        overview(app),
        app.scroll,
        colors,
    )
}

fn health_lines(app: &App) -> Vec<String> {
    if app.error.is_some() {
        return vec!["Monitoring coverage unknown · refresh to get current agent status.".into()];
    }
    let Some(status) = &app.status else {
        return vec!["Waiting for local agent status; health is unknown.".to_owned()];
    };
    let identity = &status.process_identity;
    let mut protection = crate::coverage::details(status);
    protection.extend([
        String::new(),
        "PROCESS IDENTITY".to_owned(),
        if identity.exact_enabled {
            format!(
                "Exact kernel birth | {}",
                if identity.healthy {
                    "source healthy"
                } else {
                    "source degraded"
                }
            )
        } else {
            "Legacy fork/procfs generation".to_owned()
        },
    ]);
    if identity.exact_enabled {
        if let Some(c) = identity.kernel_counters {
            protection.push(format!(
                "Read/map loss {} | tail-call loss {} | pidfd binding gaps {}",
                c[0], c[1], c[2]
            ));
        }
        if let Some(c) = identity.kernel_counters {
            protection.push(format!(
                "Memfd syscall coverage: native x86-64 | excluded ABI observations {}",
                c[4]
            ));
        }
        protection.push(format!(
            "Live query refusals {} | event attribution refusals {}",
            identity.reader_counters[1], identity.reader_counters[3]
        ));
    }
    let input = &status.filesystem.input_access;
    if let Some(line) = crate::recording_health::file_line(
        status.filesystem.attribution_losses,
        &status.filesystem.attribution_loss_causes,
    ) {
        protection.push(line);
    }
    let accounts = &status.identity_context;
    protection.extend([
        String::new(),
        "USER AND GROUP CONTEXT".into(),
        format!(
            "Configured {} | active {} | local names {} | live snapshots {}",
            accounts.configured,
            accounts.active,
            accounts.account_names,
            accounts.process_snapshots
        ),
        format!(
            "Observed {} | queued {} | queue omissions {}",
            accounts.events_normalized, accounts.jobs_admitted, accounts.queue_drops
        ),
        format!(
            "Snapshot unavailable {} | rate limited {} | source errors {}",
            accounts.snapshots_unavailable,
            accounts.snapshots_rate_limited,
            accounts.source_failures
        ),
        format!(
            "Memory observations {} | evicted {}",
            accounts.retained_observations, accounts.cache_evictions
        ),
    ]);
    protection.push(crate::authentication::health(&accounts.authentication));
    if let Some(reason) = &accounts.last_error {
        protection.push(format!("Identity context: {}", safe(reason)));
    }
    let interpreter = &status.interpreter_evidence;
    let mutation = &status.persistence_evidence;
    protection.extend([
        String::new(),
        "PERSISTENCE EVIDENCE".into(),
        format!(
            "Configured {} | active {} | cgroup scopes {} | selected locations {}",
            mutation.configured, mutation.active, mutation.scopes, mutation.targets
        ),
        format!(
            "Observed {} | missing exec proof {} | pending {} | retained native proofs {}",
            mutation.events_normalized,
            mutation.unbound_events,
            mutation.pending_bindings,
            mutation.retained_proofs
        ),
        format!(
            "Source gaps {} | ring loss {} | delivery loss {}",
            mutation.source_failures, mutation.ring_drops, mutation.queue_events_dropped
        ),
        "Confirmed changes precede any response; missing exec proof remains investigable.".into(),
    ]);
    if let Some(reason) = &mutation.last_error {
        protection.push(format!("Persistence evidence: {}", safe(reason)));
    }
    if mutation.waiting_for_scope {
        protection.push(
            "Waiting for selected service cgroup; response unavailable until fresh attachment."
                .into(),
        );
    }
    if mutation.failure_latched {
        protection
            .push("Persistence collection requires agent restart after the reported gap.".into());
    }
    if mutation.source_generation > 0 {
        protection.push(format!(
            "Attachment {} | recoveries {} | old native proof cannot be reused",
            mutation.source_generation, mutation.recoveries
        ));
    }
    if let Some(reason) = &mutation.last_gap {
        protection.push(format!("Last persistence gap: {}", safe(reason)));
    }
    protection.extend([
        String::new(),
        "INTERPRETER EVIDENCE".into(),
        format!(
            "Configured {} | active {} | exact cgroup scopes {} | pinned runtimes {}",
            interpreter.configured, interpreter.active, interpreter.scopes, interpreter.runtimes
        ),
        format!(
            "Observed {} | unqualified inputs {} | binding gaps {}",
            interpreter.events_normalized,
            interpreter.unqualified_inputs,
            interpreter.binding_refusals
        ),
        format!(
            "Source gaps {} | ring loss {} | repeated reads {}",
            interpreter.source_failures, interpreter.ring_drops, interpreter.coalesced_reads
        ),
        "Launch/read observations do not prove executed statements or maliciousness.".into(),
    ]);
    if let Some(reason) = &interpreter.last_error {
        protection.push(format!("Interpreter evidence: {}", safe(reason)));
    }
    protection.extend(crate::runtime_context::lines(interpreter));
    protection.extend([
        String::new(),
        "INPUT FILE ACCESS".into(),
        format!(
            "Configured {} | active {} | directories {} (immediate children)",
            input.configured, input.active, input.directories
        ),
        format!(
            "Observed {} | coalesced {} ({}s) | queue drops {}",
            input.events_normalized,
            input.events_coalesced,
            input.coalesce_window_seconds,
            input.queue_events_dropped
        ),
        format!(
            "Kernel overflows {} | path gaps {} | attribution gaps {}",
            input.kernel_queue_overflows, input.path_resolution_losses, input.attribution_losses
        ),
        "Access is not proof of script execution; operation-time execution is unavailable.".into(),
    ]);
    if let Some(reason) = &input.last_error {
        protection.push(format!("Input access unavailable: {}", safe(reason)));
    }
    protection.extend([String::new(), "NETWORK ISOLATION".to_owned()]);
    if let Some(response) = &app.isolation {
        let s = &response.status;
        protection.push(
            match s.active {
                Some(true) => "Host network isolated at verification",
                Some(false) => "Host network not isolated at verification",
                None => "Network isolation unconfirmed",
            }
            .into(),
        );
        protection.push(format!(
            "{} | configured {} | kernel active {} | revision {}",
            safe(&s.state),
            s.enabled,
            s.active.map_or("unknown", |v| if v { "yes" } else { "no" }),
            s.generation
        ));
        protection.push(format!(
            "Management exceptions {} | default lease {}s | maximum {}s",
            s.management_rule_count, s.default_lease_seconds, s.max_lease_seconds
        ));
        if let Some(seconds) = s.remaining_seconds {
            protection.push(format!("Kernel lease approximately {seconds}s remaining; expires independently of the agent."));
        }
        if let Some(at) = s.verified_unix_ms {
            protection.push(format!(
                "Last kernel verification: {}",
                crate::timestamp::local_datetime(at)
            ));
        }
        if let Some(reason) = &s.degraded_reason {
            protection.push(format!("Network state: {}", safe(reason)));
        }
        if !s.enabled {
            protection.push("New isolation is disabled; configure prevention.network_isolation and exact management paths.".into());
        }
    } else if let Some(error) = &app.isolation_error {
        protection.push(format!("Network isolation unavailable: {}", safe(error)));
    } else {
        protection.push("Network isolation status unavailable.".into());
    }
    protection.push(if app.isolation_controls{"Network controls selected: i inspect/isolate or renew; o inspect/release; Esc execution controls."}else{"Press n for network isolation controls; no network change occurs until explicit confirmation."}.into());
    if app.isolation_busy {
        protection.push("Network request pending. Kernel outcome is not yet confirmed.".into());
    }
    if let Some(preview) = &app.isolation_preview {
        protection.push(format!(
            "Target boot {} | network namespace {}",
            safe(&preview.target.boot_session_id),
            safe(&preview.target.namespace_id)
        ));
        for rule in &preview.management_allow {
            protection.push(format!("Configured exception: {}", safe(rule)));
        }
        if preview.active_management_allow != preview.management_allow {
            for rule in &preview.active_management_allow {
                protection.push(format!("Existing lease exception: {}", safe(rule)));
            }
        }
    }
    protection.extend([String::new(), "WORKLOAD AUDIT".to_owned()]);
    let history = &status.event_history;
    protection.push(if !history.enabled {
        "EVENT HISTORY · volatile; persistence off. Process context resets on agent restart.".into()
    } else {
        format!(
            "EVENT HISTORY · persistent · recording {} · up to {} hours · {} / {} MiB",
            history.active,
            history.retention_hours,
            history.disk_bytes / 1_048_576,
            history.max_bytes / 1_048_576
        )
    });
    if let Some(reason) = &history.last_error {
        protection.push(format!(
            "History gap: {} · detection continues",
            safe(reason)
        ));
    }
    protection.extend(crate::recording_health::history_lines(history));
    protection.extend(crate::recording_health::alert_lines(
        status.alert_rate_limit.as_ref(),
    ));
    protection.extend(crate::recording_health::file_actor_lines(
        status.file_actor.as_ref(),
    ));
    if let Some(response) = &app.workload {
        let s = &response.status;
        protection.push(format!(
            "Selected profile {} · b behavior controls · [ previous / ] next profile",
            safe(response.profile_id.as_deref().unwrap_or("default"))
        ));
        for profile in &response.profiles {
            protection.push(format!(
                "Profile {} · {} · identity {} · response {}",
                safe(&profile.id),
                safe(&profile.status.service_unit),
                profile.status.active,
                profile
                    .status
                    .behavior_policy
                    .as_ref()
                    .map_or("unavailable", |p| p.mode.as_str())
            ));
        }
        protection.push(format!(
            "Mode {} | service {} | policy v{} | identity verified {}",
            safe(&s.mode),
            safe(&s.service_unit),
            s.policy_version,
            s.active
        ));
        protection.extend(crate::service_verification::lines(
            s.service_verification.as_ref(),
        ));
        if s.approved_network_roots > 0 {
            protection.push(format!("Approved network-chain roots: {} | approved-image response requires separate network/process-write permission",s.approved_network_roots));
        }
        protection.push(format!(
            "SSH payload permission: {} | policy-only network/write/execute; manual guards remain",
            s.ssh_payload_response_opt_in
        ));
        if let Some(reason) = &s.degraded_reason {
            protection.push(format!("Unavailable: {}", safe(reason)));
        }
        protection.push(format!(
            "Allowed {} | exceptions {} | violations {} | unverifiable {} | dropped {}",
            s.allowed, s.excepted, s.violations, s.unavailable, s.dropped
        ));
        protection.push(format!(
            "Behavior: sources configured {} | tracked {} | findings {} | expired {} | gaps {}",
            s.behavior_sources_available,
            s.behavior_tracked,
            s.behavior_findings,
            s.behavior_expired,
            s.behavior_losses
        ));
        if let Some(policy) = &s.behavior_policy {
            protection.push(format!(
                "BEHAVIOR RESPONSE · {} · {} · policy v{} · mode revision {} · active {}",
                policy.mode.as_str(),
                policy.action.signal_name(),
                policy.policy_version,
                policy.mode_generation,
                policy.active
            ));
            protection.push(format!("Response classes: network/write/exec {}; process writes {}; anonymous RWX {}; unlinked images {}; approved network/process write {}; interpreter/process write {}; selected program/process write {}; qualified persistence {}; file tampering {}; legacy persistence detection only",policy.network_execution_enabled,policy.process_write_enabled,policy.executable_memory_enabled,policy.unlinked_execution_enabled,policy.approved_process_write_enabled,policy.interpreter_process_write_enabled,policy.selected_process_write_enabled,policy.persistence_mutation_enabled,policy.file_tampering_enabled));
            protection.push(if app.behavior_controls{"Behavior controls selected: o Off now; a Audit / e Enforce twice; Esc execution controls.".into()}else{"Press b to select behavior controls; o/a/e currently address execution protection.".into()});
            if let Some(reason) = &policy.degraded_reason {
                protection.push(format!("Behavior policy unavailable: {}", safe(reason)));
            }
            protection.push(format!("Decisions {} | Audit {} | exceptions {} | refused {} | signals {} | exited {} | unconfirmed {}",policy.retained_decisions,policy.would_terminate,policy.excepted,policy.refused,policy.signal_sent,policy.exit_confirmed,policy.unconfirmed));
            if policy.exception_active {
                protection.push(format!(
                    "Maintenance exception until {}",
                    policy
                        .exception_expires_unix_ms
                        .map(crate::timestamp::local_datetime)
                        .unwrap_or_default()
                ));
            }
            for decision in &response.behavior_decisions {
                protection.push(format!(
                    "{} · PID {} · {} · {}",
                    crate::timestamp::local_datetime(decision.updated_unix_ms),
                    decision.process.pid,
                    safe(crate::behavior_policy::outcome_label(
                        &decision.outcome,
                        decision.signal_sent,
                        decision.exit_confirmed
                    )),
                    safe(&decision.reason)
                ));
            }
        }
        protection.push(format!(
            "Finding-time response checks: {} | passed {} | refused {}",
            s.behavior_response_reviews,
            s.behavior_response_reviewable,
            s.behavior_response_refused
        ));
        if let Some(reason) = &s.last_behavior_response_reason {
            protection.push(format!(
                "Last response check: {} (historical; inspect again before acting)",
                safe(reason)
            ));
        }
        for review in &response.response_reviews {
            protection.push(format!(
                "{} · PID {} · {} · {}",
                crate::timestamp::local_datetime(review.observed_unix_ms),
                review.process.pid,
                safe(&review.outcome),
                safe(&review.reason)
            ));
        }
        if !response.response_reviews.is_empty() {
            protection.push("Finding-time reviews cover this run. Durable policy decisions separately record any action.".into());
        }
        if let Some(reason) = &s.last_unavailable_reason {
            protection.push(format!("Last observation gap: {}", safe(reason)));
        }
        protection.push(
            "Post-execution audit permits execution; deviations are not malware verdicts.".into(),
        );
    } else {
        protection.push(format!(
            "Unavailable: {}",
            safe(app.workload_error.as_deref().unwrap_or("pending"))
        ));
    }
    protection.extend([String::new(), "EXECUTION PROTECTION".to_owned()]);
    if app.service_restart_available {
        protection.push(format!(
            "Agent service PID {} | x restart (press twice within 10 seconds)",
            status.pid
        ));
    }
    if let Some(state) = &app.protection {
        protection.push(format!("Mode {} | hook active {} | policy version {} | mode revision {} | persistent control {}",
            safe(&state.mode), state.active, state.policy_version, state.mode_generation, state.control_available));
        if let Some(label) = &state.policy_label {
            protection.push(format!("Policy label: {}", safe(label)));
        }
        if let Some(reason) = &state.degraded_reason {
            protection.push(format!("Degraded: {}", safe(reason)));
        }
        protection.push(format!("Decisions: allowed {} | would block {} | blocked {} | unavailable {} | overflows {} | max {} µs",
            state.allowed, state.would_block, state.blocked, state.unavailable,
            state.queue_overflows, state.max_decision_latency_us));
        protection.push(format!("Inspection deadline {} ms | history {} | synchronized through {} / {} | retention {} records",
            state.inspection_timeout_ms, if state.decision_store.configured { "local disk" } else { "memory only" },
            state.decision_store.persisted_sequence, state.decision_store.latest_sequence, state.decision_store.retention_limit));
        if state.decision_store.unclean_shutdowns > 0 {
            protection.push(format!(
                "History has {} unclean shutdowns; final unsynchronized outcomes may be missing.",
                state.decision_store.unclean_shutdowns
            ));
        }
        if let Some(error) = &state.decision_store.error {
            protection.push(format!("Decision history degraded: {}", safe(error)));
        }
        for mount in &state.mount_paths {
            protection.push(format!("Mount: {}", safe(mount)));
        }
        if state.control_available {
            protection.push("Controls: o off | a audit | e enforce. Press the same key twice to confirm; changes persist locally.".to_owned());
        } else {
            protection.push(
                "Mode control requires a staged local policy and protected mode state path."
                    .to_owned(),
            );
        }
        for decision in state.recent.iter().rev().take(8) {
            protection.push(format!(
                "{} · pid {:?} · {} · {}",
                safe(crate::behavior_policy::decision_label(decision)),
                decision.reported_pid,
                safe(&decision.reason),
                decision
                    .sha256
                    .as_deref()
                    .map(safe)
                    .unwrap_or_else(|| "digest unavailable".to_owned())
            ));
        }
    } else {
        protection.push(app.protection_error.as_ref().map_or_else(
            || "Waiting for local protection state.".to_owned(),
            |error| format!("Protection state unavailable: {}", safe(error)),
        ));
    }
    protection.push(String::new());
    if app.status_details {
        protection.extend(overview(app));
        return protection;
    }
    let mut lines = vec![
        format!(
            "Agent {:?} | PID {} | uptime {}s",
            status.state, status.pid, status.uptime_seconds
        ),
        "Source counters describe the agent's report at the last local read.".to_owned(),
        "Host CPU, RAM, and disk capacity are not exposed by this local agent interface."
            .to_owned(),
        String::new(),
    ];
    protection.append(&mut lines);
    protection.extend(super::overview::privacy(status));
    protection
}

fn health_view(frame: &mut Frame, area: Rect, app: &App, colors: bool) -> ScrollCue {
    if area.width < 72 || area.height < 15 || app.status_details {
        return text(
            frame,
            area,
            if app.status_details {
                "Detailed agent status"
            } else {
                "Collection health and privacy"
            },
            health_lines(app),
            app.scroll,
            colors,
        );
    }
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(1)])
        .split(area);
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(sections[0]);
    let agent = app.status.as_ref().map_or_else(
        || "Unknown".to_owned(),
        |status| format!("{:?}", status.state),
    );
    metric_card(
        frame,
        cards[0],
        "Agent response",
        agent,
        "Latest local read".to_owned(),
        colors,
    );
    let processes = app.status.as_ref().map_or_else(
        || "Unknown".to_owned(),
        |status| status.process_events_normalized.to_string(),
    );
    metric_card(
        frame,
        cards[1],
        "Process records",
        processes,
        "Since agent start".to_owned(),
        colors,
    );
    let issues = app
        .status
        .as_ref()
        .and_then(|status| super::overview::reported_issue_count(status))
        .map_or_else(|| "Unknown".to_owned(), |count| count.to_string());
    metric_card(
        frame,
        cards[2],
        "Reported issues",
        issues,
        "Cumulative indicators".to_owned(),
        colors,
    );
    text(
        frame,
        sections[1],
        "Collection, retention and privacy",
        health_lines(app),
        app.scroll,
        colors,
    )
}

fn investigation_view(frame: &mut Frame, area: Rect, app: &App, colors: bool) -> ScrollCue {
    let Some(response) = &app.detail else {
        return text(
            frame,
            area,
            "Alert investigation · cited evidence",
            detail(app),
            app.scroll,
            colors,
        );
    };
    if area.width < 72 || area.height < 15 {
        return text(
            frame,
            area,
            "Alert investigation · cited evidence",
            detail(app),
            app.scroll,
            colors,
        );
    }
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(1)])
        .split(area);
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(sections[0]);
    let alert = &response.alert;
    metric_card(
        frame,
        cards[0],
        "Severity",
        alert.severity.to_string().to_uppercase(),
        format!("Rule score {}/100", alert.risk.score),
        colors,
    );
    metric_card(
        frame,
        cards[1],
        "Process",
        format!("PID {}", alert.process.pid),
        if alert.process.start_time_monotonic_ns.is_some() {
            "Exact generation known".to_owned()
        } else {
            "Generation unavailable".to_owned()
        },
        colors,
    );
    metric_card(
        frame,
        cards[2],
        "Cited evidence",
        alert.evidence.len().to_string(),
        "References, not full history".to_owned(),
        colors,
    );
    text(
        frame,
        sections[1],
        "Investigation details · [ / ] sections",
        detail(app),
        app.scroll,
        colors,
    )
}

pub(super) fn draw_with_limit(
    frame: &mut Frame,
    app: &App,
    colors: bool,
    icons: bool,
    busy: bool,
    age: Option<u64>,
) -> Option<u16> {
    frame.render_widget(Block::default().style(base_style(colors)), frame.area());
    let wide_navigation = frame.area().width >= 144 && frame.area().height >= 22;
    let work_area = if wide_navigation {
        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(24), Constraint::Min(1)])
            .split(frame.area());
        side_navigation(frame, columns[0], app, colors);
        columns[1]
    } else {
        frame.area()
    };
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(work_area);
    let mut tabs = Vec::new();
    let icons = icons && work_area.width >= 70;
    for (view, label, icon) in [
        (View::Overview, "1 Overview", '\u{f015}'),
        (View::Defense, "5 Defense", '\u{f132}'),
        (View::Alerts, "2 Alerts", '\u{f0f3}'),
        (View::Processes, "3 Processes", '\u{f0e8}'),
        (View::Health, "4 Health", '\u{f201}'),
    ] {
        if view == View::Defense && work_area.width < 90 {
            continue;
        }
        let label = if icons {
            format!("{icon} {label}")
        } else {
            label.to_owned()
        };
        if !app.hunt.visible && view == app.view {
            tabs.push(Span::styled(
                format!("[{label}]"),
                tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
            ));
        } else {
            tabs.push(Span::styled(label, tone(Tone::Muted, colors)));
        }
        tabs.push(Span::raw("  "));
    }
    if work_area.width >= 94 {
        tabs.push(Span::styled(
            if app.hunt.visible {
                "[6 Hunt]"
            } else {
                "6 Hunt"
            },
            tone(Tone::Accent, colors),
        ));
    }
    let heading = if wide_navigation {
        vec![
            Line::from(vec![
                Span::styled("DarkAegis / ", tone(Tone::Muted, colors)),
                Span::styled(
                    view_name(app),
                    tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from("Local investigation and execution protection control"),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled(
                    if icons {
                        "\u{f132} DarkAegis"
                    } else {
                        "DarkAegis"
                    },
                    tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                ),
                Span::raw(if app.view == View::Defense {
                    "  [5 Defense]"
                } else {
                    "  LOCAL | 5 Defense"
                }),
            ]),
            Line::from(tabs),
        ]
    };
    frame.render_widget(Paragraph::new(heading).style(base_style(colors)), parts[0]);
    let state = if let Some(error) = &app.error {
        format!("UNAVAILABLE / STALE: {} | r: refresh newest", safe(error))
    } else {
        format!(
            "{} | response age: {} | {}",
            if busy {
                "Query pending; navigation/quit remain active"
            } else {
                "Local IPC"
            },
            age.map_or_else(
                || "awaiting fresh data; visible fields may be cached".to_owned(),
                |value| format!("{value}s")
            ),
            if app.activity_process.is_some() {
                "Stable activity snapshot"
            } else {
                "Live pages, not snapshots"
            }
        )
    };
    let state_tone = if app.error.is_some() {
        Tone::Failure
    } else if busy {
        Tone::Caution
    } else if age.is_some() {
        Tone::Fresh
    } else {
        Tone::Muted
    };
    let status_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(parts[1]);
    let state = if work_area.width < 70 {
        if app.error.is_some() {
            "UNAVAILABLE / STALE: local read failed; r retry".to_owned()
        } else if busy {
            "Query pending; navigation and quit active".to_owned()
        } else {
            format!(
                "Local IPC | age {}",
                age.map_or_else(|| "pending".to_owned(), |value| format!("{value}s"))
            )
        }
    } else {
        state
    };
    frame.render_widget(
        Paragraph::new(state).style(base_style(colors).patch(tone(state_tone, colors))),
        status_rows[0],
    );
    let scroll_cue = if work_area.width < 40 || work_area.height < 10 {
        frame.render_widget(
            Paragraph::new(
                "Terminal too small for panes. Resize to at least 40x10. q exits safely.",
            ),
            parts[2],
        );
        None
    } else if app.hunt.visible {
        Some(text(
            frame,
            parts[2],
            "SHA-256 Hunt · local evidence",
            app.hunt.lines(),
            app.scroll,
            colors,
        ))
    } else if let Some(panel) = &app.evidence {
        Some(text(
            frame,
            parts[2],
            "Portable evidence · local snapshot",
            panel.lines.clone(),
            app.scroll,
            colors,
        ))
    } else if app.follow_up.visible() {
        Some(text(
            frame,
            parts[2],
            "Local follow-ups · saved on this machine",
            app.follow_up.lines(),
            app.scroll,
            colors,
        ))
    } else if app.help {
        Some(text(
            frame,
            parts[2],
            "Keyboard help / local control limits",
            help(),
            app.help_scroll,
            colors,
        ))
    } else {
        match app.view {
            View::Overview => Some(overview_view(frame, parts[2], app, colors)),
            View::Health => Some(health_view(frame, parts[2], app, colors)),
            View::Defense => Some(text(
                frame,
                parts[2],
                "Defense / protection and response",
                super::defense::lines(app),
                app.scroll,
                colors,
            )),
            View::Alerts | View::Processes if app.activity_process.is_some() => Some(text(
                frame,
                parts[2],
                "Exact process > observed path and activity",
                super::activity::lines(app),
                app.scroll,
                colors,
            )),
            View::Alerts if app.ancestry_process.is_some() => Some(text(
                frame,
                parts[2],
                "Alert > exact process ancestry",
                ancestry_lines(app),
                app.scroll,
                colors,
            )),
            View::Alerts if app.feature_process.is_some() => Some(text(
                frame,
                parts[2],
                "Alert > exact process features",
                feature_lines(app, parts[2].width),
                app.scroll,
                colors,
            )),
            View::Alerts if app.fault_evidence_id.is_some() => Some(text(
                frame,
                parts[2],
                "Alert > exact cited fault",
                fault_evidence(app),
                app.scroll,
                colors,
            )),
            View::Alerts if app.detail_id.is_some() => {
                Some(investigation_view(frame, parts[2], app, colors))
            }
            View::Alerts => {
                alerts(frame, parts[2], app, colors);
                None
            }
            View::Processes if app.ancestry_process.is_some() => Some(text(
                frame,
                parts[2],
                "Process > exact ancestry",
                ancestry_lines(app),
                app.scroll,
                colors,
            )),
            View::Processes if app.feature_process.is_some() => Some(text(
                frame,
                parts[2],
                "Process > exact features",
                feature_lines(app, parts[2].width),
                app.scroll,
                colors,
            )),
            View::Processes => {
                processes(frame, parts[2], app, colors);
                None
            }
        }
    };
    let secondary = if app.hunt.visible {
        Some("Advisory only · no change to prevention".to_owned())
    } else if let Some(panel) = &app.evidence {
        Some(panel.summary())
    } else if app.follow_up.visible() {
        Some("Bookmarks do not extend evidence retention".to_owned())
    } else if app.help {
        scroll_cue.map(|cue| cue.label(work_area.width < 70))
    } else if app.view == View::Alerts && app.detail_id.is_none() && scroll_cue.is_none() {
        Some(alert_scope_line(app, work_area.width))
    } else if app.view == View::Processes && scroll_cue.is_none() {
        Some(if work_area.width < 70 {
            "Observed graph; not full host census".to_owned()
        } else {
            "Observed process graph, not a complete host census".to_owned()
        })
    } else {
        scroll_cue.map(|cue| {
            let prefix = if app.view == View::Alerts && app.detail_id.is_some() {
                if work_area.width < 70 {
                    app.detail_section.short_label()
                } else {
                    app.detail_section.label()
                }
            } else {
                "Scroll"
            };
            format!("{prefix} · {}", cue.label(work_area.width < 70))
        })
    };
    if let Some(secondary) = secondary {
        frame.render_widget(
            Paragraph::new(secondary).style(base_style(colors).patch(tone(Tone::Accent, colors))),
            status_rows[1],
        );
    }
    let footer = if work_area.width < 70 {
        if app.help {
            "Esc close | ↑↓ scroll | q quit".to_owned()
        } else if let Some(duration) = &app.isolation_duration {
            format!(
                "Lease seconds: {} | Enter reason Esc cancel",
                safe(duration)
            )
        } else if let Some(reason) = &app.isolation_reason {
            if app.isolation_confirm {
                format!("y confirms {:?}; Esc cancels", app.isolation_action)
            } else {
                format!("Reason: {} | Enter review Esc cancel", safe(reason))
            }
        } else if let Some(reason) = &app.response_reason {
            if app.response_confirm {
                format!("y sends {}; Esc cancels", app.response_action.signal_name())
            } else {
                format!("Reason: {} | Enter review Esc cancel", safe(reason))
            }
        } else if let Some(prompt) = &app.prompt {
            format!("Rule: {} | Enter apply Esc cancel", safe(prompt))
        } else if let Some(note) = &app.note {
            safe(note)
        } else {
            match app.view {
                View::Overview => "6 hunt  c/h/m/l/i alerts  5 defense  4 health  d status  ?  q",
                View::Health | View::Defense if app.behavior_controls => {
                    "BEHAVIOR: o Off now a/e twice Esc gate r refresh q quit"
                }
                View::Health | View::Defense if app.isolation_controls => {
                    "NETWORK: i inspect/isolate o release Esc back r refresh"
                }
                View::Health | View::Defense => {
                    "GATE: o/a/e twice b behavior n network r refresh ? help"
                }
                View::Alerts | View::Processes if app.activity_process.is_some() => {
                    "Esc back  n/p history  r newest  i features  q quit"
                }
                View::Alerts if app.ancestry_process.is_some() => {
                    "Esc alert  ↑↓ scroll  r recheck  q quit"
                }
                View::Alerts if app.feature_process.is_some() => {
                    "Esc alert  f view  ↑↓ scroll  r retry  q quit"
                }
                View::Alerts if app.fault_evidence_id.is_some() => {
                    "Esc detail  ↑↓ scroll  r retry  q quit"
                }
                View::Alerts if app.detail_id.is_some() => {
                    "Esc back  E export  b bookmark  w activity"
                }
                View::Alerts if app.showing_related_alerts() => {
                    "Esc return  Enter detail  z repeats  w activity  q quit"
                }
                View::Alerts => "↑↓ select  Enter detail  z repeats  g related  q quit",
                View::Processes if app.ancestry_process.is_some() => {
                    "Esc processes  ↑↓ scroll  r recheck  q quit"
                }
                View::Processes if app.feature_process.is_some() => {
                    "Esc processes  f view  r retry  q quit"
                }
                View::Processes => {
                    "↑↓ select  Enter alerts  w activity  i features  t terminate  q quit"
                }
            }
            .to_owned()
        }
    } else if app.help {
        "Esc / ? close help   ↑↓ / j k scroll   q quit\nUnderlying view and filters stay unchanged."
            .to_owned()
    } else if let Some(duration) = &app.isolation_duration {
        format!(
            "Network isolation / explicit renewal · finite kernel lease\nLease seconds: {} | Backspace edit / Enter reason / PgUp PgDn review / Esc cancel",
            safe(duration)
        )
    } else if let Some(reason) = &app.isolation_reason {
        let action = if app.isolation_action == darkaegis_protocol::NetworkIsolationAction::Release
        {
            "Release isolation"
        } else if app
            .isolation_preview
            .as_ref()
            .is_some_and(|p| p.lease_id.is_some())
        {
            "Renew isolation"
        } else {
            "Isolate network"
        };
        format!(
            "{}{}\n{}",
            action,
            if app.isolation_action == darkaegis_protocol::NetworkIsolationAction::Isolate {
                format!(
                    " for {}s; explicit management exceptions above",
                    app.isolation_seconds
                )
            } else {
                String::new()
            },
            if app.isolation_confirm {
                "Press y to confirm this host/namespace only; Esc cancels".into()
            } else {
                format!(
                    "Reason: {} | Enter review / PgUp PgDn inspect paths / Esc cancel",
                    safe(reason)
                )
            }
        )
    } else if let Some(reason) = &app.response_reason {
        let preview = app.response_preview.as_ref();
        format!(
            "{} PID {} · UID {} · {}\n{}",
            app.response_action.signal_name(),
            preview.map_or(0, |p| p.target.pid),
            preview.and_then(|p| p.user_id).unwrap_or(0),
            safe(
                preview
                    .and_then(|p| p.executable.as_deref())
                    .unwrap_or("unknown executable")
            ),
            if app.response_confirm {
                format!(
                    "Press y to send {} to this process only; Esc cancels",
                    app.response_action.signal_name()
                )
            } else {
                format!("Reason: {} | Enter review / Esc cancel", safe(reason))
            }
        )
    } else if let Some(prompt) = &app.prompt {
        format!("Exact rule ID: {} | Enter apply / Esc cancel", safe(prompt))
    } else if let Some(note) = &app.note {
        safe(note)
    } else {
        match app.view {
            View::Overview if app.status_privacy => "Esc overview   d detailed status   r refresh   ? help   q quit\nEffective state only; requested settings and other off-host sinks are not inventoried.",
            View::Overview => "6 hunt  c/h/m/l/i alerts  p privacy  d status  5 defense   4 health   r refresh   ? help   q quit\nRetained counts are not unread alerts; Health has explicit protection mode controls.",
            View::Health | View::Defense if app.isolation_controls => "NETWORK: i inspect/isolate or renew   o inspect/release   Esc execution controls   r refresh\nReview exact management paths, duration and reason; separate y confirms.   ? help   q quit",
            View::Health | View::Defense if app.behavior_controls => "BEHAVIOR: o Off now   a Audit / e Enforce twice   Esc execution controls   n network   q quit\nEnforce sends the configured signal to the verified payload; no tree or service termination.",
            View::Health | View::Defense if app.service_restart_available => "o off   a audit   e enforce   b behavior   n network   x restart (twice)   r refresh   q quit\nExecution mode controls; b selects behavior policy, n selects network containment.",
            View::Health | View::Defense => "o off   a audit   e enforce (press twice)   b behavior   n network   r refresh   q quit\nExecution mode controls; b selects behavior policy, n selects network containment.",
            View::Alerts | View::Processes if app.activity_process.is_some() => "Esc back   n/p stored history   r newest   i features   ↑↓ / j k scroll\nRetained process path and activity; no automatic refresh.   ? help   q quit",
            View::Alerts if app.ancestry_process.is_some() => "Esc alert   ↑↓ / j k scroll   r recheck exact ancestry   ? help   q quit\nSequential graph reads are not an atomic snapshot or liveness proof.",
            View::Alerts if app.feature_process.is_some() => "Esc alert   f all/known/unavailable   ↑↓ / j k scroll   r retry exact query\nFeature references are not event bodies or an incident verdict.   ? help   q quit",
            View::Alerts if app.fault_evidence_id.is_some() => "Esc alert detail   ↑↓ / j k scroll   r retry exact cited fault\nMinimized opt-in projection, not a full crash record.   ? help   q quit",
            View::Alerts if app.detail_id.is_some() && app.showing_related_alerts() => "Esc related alerts  E export  b bookmark  [/] sections  0 full  PgDn audit refs  v IDs\ne cited fault  i features  |  source-event bodies unavailable  |  ? help",
            View::Alerts if app.detail_id.is_some() => "Esc back  E export  b bookmark  [/] 0 full  PgDn audit refs  v IDs  t terminate  T force\nw activity i features a tree g related; fault projection opt-in; ? help  q quit",
            View::Alerts if app.showing_related_alerts() => "Esc return   Enter detail   i features   a ancestry   n/p pages   o page sort\nExact-process alerts only; not a complete activity timeline.   ? help   q quit",
            View::Alerts => "↑↓ select   Enter detail   z expand/group repeats   g related   w activity   n/p pages\no page sort   s severity   / rule   m history   c clear   ? help   q quit",
            View::Processes if app.ancestry_process.is_some() => "Esc process list   ↑↓ / j k scroll   r recheck exact ancestry\nSequential graph reads are not an atomic snapshot or liveness proof.   ? help   q quit",
            View::Processes if app.feature_process.is_some() => "Esc process list   f all/known/unavailable   ↑↓ / j k scroll   r retry exact query\nFeature references are not event bodies or an incident verdict.   ? help   q quit",
            View::Processes => "↑↓ select   Enter exact-process alerts   w activity   i features   a ancestry   n/p pages\nr first page   t terminate   Shift+T force   Tab / 1-5 views   ? help   q quit",
        }
        .to_owned()
    };
    let footer = if app.hunt.visible {
        app.hunt.footer()
    } else if let Some(panel) = &app.evidence {
        panel.footer()
    } else if app.follow_up.visible() {
        app.follow_up.footer()
    } else if app.view == View::Alerts
        && !app.help
        && app.prompt.is_none()
        && app.ancestry_process.is_none()
        && app.feature_process.is_none()
        && app.fault_evidence_id.is_none()
        && app.detail_id.is_none()
    {
        app.note.as_ref().map_or_else(
            || alert_footer(app, work_area.width),
            |note| format!("{}\n{}", safe(note), alert_page_line(app, work_area.width)),
        )
    } else if app.view == View::Processes
        && !app.help
        && app.prompt.is_none()
        && app.ancestry_process.is_none()
        && app.feature_process.is_none()
    {
        app.note.as_ref().map_or_else(
            || process_footer(app, work_area.width),
            |note| {
                format!(
                    "{}\n{}",
                    safe(note),
                    process_page_line(app, work_area.width)
                )
            },
        )
    } else {
        footer
    };
    frame.render_widget(
        Paragraph::new(styled_footer(&footer, colors)).style(base_style(colors)),
        parts[3],
    );
    scroll_cue.map(|cue| cue.max_scroll)
}

fn overview(app: &App) -> Vec<String> {
    if app.status_privacy {
        return app.status.as_ref().map_or_else(
            || vec!["Waiting for daemon status; no capture or privacy state inferred.".to_owned()],
            |status| super::overview::privacy(status),
        );
    }
    if !app.status_details {
        return app.status.as_ref().map_or_else(
            || vec!["Waiting for daemon status; no health or privacy state inferred.".to_owned()],
            |status| {
                let report = darkaegis_protocol::coverage::CoverageReport::from_status(status);
                let mut lines = if app.error.is_some() {
                    vec!["Monitoring coverage unknown · last status is stale.".into()]
                } else {
                    vec![
                        crate::coverage::summary(&report),
                        crate::coverage::restart(&report),
                    ]
                };
                lines.extend(super::defense::summary(app));
                lines.push(String::new());
                lines.extend(super::overview::summary(
                    status,
                    app.priority.as_ref(),
                    app.priority_error.as_deref(),
                    app.priority_age_seconds(),
                ));
                lines
            },
        );
    }
    let mut lines = vec![
        "This status view is read-only; Health has explicit execution protection mode controls."
            .to_owned(),
        "Fields below describe daemon state, not a promise of complete evidence.".to_owned(),
    ];
    if let Some(status) = &app.status {
        match serde_json::to_value(status) {
            Ok(value) => flatten(&value, "", &mut lines),
            Err(_) => lines.push("Status cannot be presented.".to_owned()),
        }
    } else {
        lines.push("Waiting for daemon status.".to_owned());
    }
    if lines.len() >= MAX_LINES {
        lines.truncate(MAX_LINES - 1);
        lines.push("[status display truncated]".to_owned());
    }
    lines
}

fn help() -> Vec<String> {
    [
        "Local console with explicit response controls; socket-owner permissions apply.",
        "t / Shift+T           Inspect selected target for SIGTERM / separately consented SIGKILL",
        "Health / Defense n   Network controls: i inspect/isolate or renew; o inspect/release",
        "Network action       Review duration/paths; reason, Enter, then y. PgUp/PgDn review; Esc cancels",
        "                      Enter reason, Enter review, y confirm; Esc cancels",
        "1 / 2 / 3 / 4         Overview / Alerts / Processes / Health",
        "5 / Tab               Defense / cycle views",
        "Defense f             File quarantine, restoration and recovery review",
        "? / F1               Open or close this help",
        "Esc                   Close help; return from detail; cancel rule prompt",
        "q / Ctrl-C            Quit (q is text in input prompts)",
        "6 Hunt                Search SHA-256 (/) and manage local advisory watches",
        "E in alert detail    Preview an encrypted evidence package, then s to save",
        "b / B in Alerts       Bookmark open detail / browse private follow-ups",
        "In follow-ups         Enter resumes, l reviews receipt links, d then y removes",
        "                      Notes stay on this machine. Evidence still expires.",
        "Arrows / j / k        Select rows; scroll overview, detail or help",
        "PgUp / PgDn / Home    Scroll text; return to the beginning",
        "",
        "OVERVIEW",
        "c / h / m / l / i   Open critical/high/medium/low/info alerts in matching retention scope",
        "d                     Switch summary / detailed daemon status",
        "p                     Show reported effective capture and privacy state",
        "r                     Request fresh status",
        "Loss/failure counters are cumulative, not proof of a current incident.",
        "Expiry, eviction, filtering and suppression are not silently called loss.",
        "",
        "ALERTS",
        "Enter / Esc           Open full detail / return to summaries",
        "z                     Group/expand original file findings on this page",
        "[ / ] / 0             In detail: prior/next section / full detail",
        "                      Sections: assessment, evidence, process/risk, audit",
        "v                     In detail, show or hide exact source-event IDs",
        "e                     In detail, request a uniquely cited retained fault",
        "i                     Inspect selected alert's exact process features",
        "w                     Open local process activity snapshot; r refreshes",
        "a                     Inspect exact retained ancestry (on demand)",
        "g                     Open alerts for the exact selected process generation",
        "f                     In feature view: triage / all / known / unavailable",
        "n / p                 Older / newer live pages (not snapshots)",
        "o                     Sort visible page: time, severity or rule score",
        "                      Sorting does not reorder alerts across pages.",
        "s                     Cycle exact severity; all follows informational",
        "/                     Type an exact rule ID; Enter apply / Esc cancel",
        "m                     Switch summaries / separately opt-in stored history",
        "c                     Clear filters (keeps exact scope in related alerts)",
        "r                     Return to newest page; retain filters",
        "Inbox dates use this terminal's local zone; detail shows the event's UTC offset.",
        "Viewport rows are filled from successive four-alert daemon pages.",
        "Inbox row counts are for the loaded page, not total retained alerts.",
        "References are not retained source-event bodies. Detail may be unavailable.",
        "Fault read requires separate opt-in; missing or expired pairs stay unavailable.",
        "Feature inspection requires an exact start generation; PID-only is refused.",
        "Esc returns from features without clearing selection or alert filters.",
        "Ancestry follows only exact fork-time parent generations; r rechecks.",
        "Related alerts are not source-event bodies or a complete activity trail.",
        "Severity, confidence and risk alone do not establish malicious intent.",
        "",
        "PROCESSES",
        "n / p / r             Next / previous / first observed process page",
        "Enter                 Open related alerts; Esc returns to the process row",
        "i                     Inspect selected exact process features",
        "w                     Open local process activity snapshot; r refreshes",
        "a                     Inspect exact retained ancestry (on demand)",
        "Missing generations cannot be replaced by PID-only matches.",
        "The observed graph is not a complete host process census or liveness proof.",
        "Process row counts are for the loaded page; next/prev are cursor hints.",
        "",
        "HEALTH",
        "d                     Toggle collection summary / detailed agent status",
        "r                     Request fresh local agent status",
        "Counts are cumulative. A missing counter is unknown, not healthy or zero.",
        "The local agent status does not report host CPU, RAM or disk capacity.",
        "",
        "SAFETY AND PRIVACY",
        "Privacy view does not read requested settings or inventory all off-host sinks.",
        "No collection/retention enablement, export, policy edits or response actions.",
        "Only the underlying view refreshes; opening help does not change its query.",
        "Pending/failed reads may leave cached fields visible, explicitly labeled.",
        "NO_COLOR=1 enables monochrome. Resize needs at least 40x10; prefer 100x30.",
        "Ctrl-C also exits from the rule prompt. SIGKILL cannot guarantee tty restore.",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn flatten(value: &serde_json::Value, prefix: &str, lines: &mut Vec<String>) {
    if lines.len() >= MAX_LINES {
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                let name = key.replace('_', " ");
                flatten(
                    value,
                    &if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix} > {name}")
                    },
                    lines,
                );
            }
        }
        serde_json::Value::Array(values) => {
            let value = values
                .iter()
                .take(32)
                .map(|value| safe(&value.to_string()))
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "{prefix}: [{value}]{}",
                if values.len() > 32 {
                    " [display truncated]"
                } else {
                    ""
                }
            ));
        }
        serde_json::Value::String(value) => lines.push(format!("{prefix}: {}", safe(value))),
        serde_json::Value::Null => lines.push(format!("{prefix}: unavailable")),
        value => lines.push(format!("{prefix}: {value}")),
    }
}

fn summary(row: &RecentAlertSummary) -> Vec<String> {
    vec![
        format!("Rule: {}", safe(&row.rule_name)),
        format!(
            "Severity {} | rule score {}/100",
            row.severity, row.risk_score
        ),
        format!("Rule ID: {}", safe(&row.rule_id)),
        String::new(),
        "PROCESS".to_owned(),
        format!(
            "PID {} | {}",
            row.process_pid,
            row.process_start_monotonic_ns
                .map_or("generation unavailable", |_| "exact generation known")
        ),
        format!(
            "Observed: {} | {}",
            timestamp::local_datetime(row.timestamp_unix_ms),
            observed_age(row.timestamp_unix_ms)
        ),
        String::new(),
        "WHY FLAGGED".to_owned(),
        safe(&row.rationale),
        String::new(),
        "EVIDENCE STATUS".to_owned(),
        "Source-event bodies unavailable here; Enter opens alert detail.".to_owned(),
        "Assessment is not proof of malicious intent.".to_owned(),
        format!("Alert ID: {}", safe(&row.alert_id)),
    ]
}

fn stacked_summary(row: &RecentAlertSummary) -> Vec<String> {
    vec![
        format!("Rule: {}", safe(&row.rule_name)),
        format!(
            "Severity {} | rule score {}/100 | PID {} | {}",
            row.severity,
            row.risk_score,
            row.process_pid,
            if row.process_start_monotonic_ns.is_some() {
                "exact generation"
            } else {
                "generation unavailable"
            }
        ),
        format!(
            "Observed: {} | {}",
            timestamp::local_datetime(row.timestamp_unix_ms),
            observed_age(row.timestamp_unix_ms)
        ),
        format!("Why: {}", safe(&row.rationale)),
        "Source-event bodies unavailable; Enter opens full detail.".to_owned(),
        "Assessment is not proof of malicious intent.".to_owned(),
    ]
}

type ProcessKey<'a> = (&'a str, darkaegis_events::ProcessGenerationDomain, u32, u64);
fn exact_process_key(row: &RecentAlertSummary) -> Option<ProcessKey<'_>> {
    let start = row.process_start_monotonic_ns.filter(|start| *start != 0)?;
    let boot = darkaegis_events::source_event_boot_session_id(&row.source_event_id)?;
    (row.process_pid != 0).then_some((boot, row.process_generation_domain, row.process_pid, start))
}

fn same_process_counts(rows: &[RecentAlertSummary]) -> HashMap<ProcessKey<'_>, usize> {
    let mut counts = HashMap::new();
    for row in rows {
        if let Some(key) = exact_process_key(row) {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    counts
}

fn detail(app: &App) -> Vec<String> {
    let Some(response) = &app.detail else {
        if let Some(book) = &app.follow_up.resumed {
            return vec![
                format!("Saved follow-up · {} · {}", book.rule_id, book.alert_id),
                format!("Handoff · {}", book.note),
                if app.error.is_some() {
                    "Original finding unavailable. Check agent status and local alert retention. A bookmark cannot restore expired evidence.".into()
                } else {
                    "Verifying the original finding…".into()
                },
                "Esc returns to follow-ups.".into(),
            ];
        }
        return vec![
            "Full detail pending or unavailable. Esc returns to summaries.".to_owned(),
            "No evidence is reconstructed from missing records.".to_owned(),
        ];
    };
    let mut lines = detail_section_lines(
        detail_lines_with_ids(response, app.show_evidence_ids),
        app.detail_section,
    );
    if let Some(book) = &app.follow_up.resumed {
        lines.insert(
            0,
            format!(
                "Local follow-up · {} receipt links · B then l to review",
                book.links.len()
            ),
        );
        if !book.note.is_empty() {
            lines.insert(1, format!("Handoff · {}", book.note));
        }
    }
    if matches!(
        app.detail_section,
        DetailSection::All | DetailSection::Evidence
    ) {
        lines.extend(app.package_evidence_lines.iter().cloned());
    }
    lines
}

fn detail_section_lines(lines: Vec<String>, section: DetailSection) -> Vec<String> {
    if section == DetailSection::All {
        return lines;
    }
    let evidence = lines.iter().position(|line| line == "WHAT THE RULE LINKED");
    let process = lines.iter().position(|line| line.starts_with("Category: "));
    let audit = lines.iter().position(|line| line == "AUDIT REFERENCES");
    let (Some(evidence), Some(process), Some(audit)) = (evidence, process, audit) else {
        // A changed detail layout must never silently discard evidence.
        return lines;
    };
    if !(evidence < process && process < audit) {
        return lines;
    }
    match section {
        DetailSection::All => lines,
        DetailSection::Assessment => lines[..evidence].to_vec(),
        DetailSection::Evidence => lines[evidence..process].to_vec(),
        DetailSection::Process => {
            let mut segment = vec!["PROCESS, ARGUMENTS & RISK".to_owned()];
            segment.extend_from_slice(&lines[process..audit]);
            segment
        }
        DetailSection::Audit => lines[audit..].to_vec(),
    }
}

fn fault_evidence(app: &App) -> Vec<String> {
    let Some(response) = &app.fault_evidence else {
        return vec![
            "Exact retained fault read pending or unavailable; no source body is reconstructed."
                .to_owned(),
            "A separate fault-evidence opt-in and a still-retained alert/source pair are required."
                .to_owned(),
        ];
    };
    if app.detail_id.as_deref() != Some(response.evidence.alert_id.as_str())
        || app.fault_evidence_id.as_deref() != Some(response.evidence.event_id.as_str())
    {
        return vec![
            "UNAVAILABLE / STALE: response IDs differ from the selected alert and source."
                .to_owned(),
        ];
    }
    fault_evidence_lines(response)
}

fn fault_evidence_lines(response: &FaultEvidenceResponse) -> Vec<String> {
    let evidence = &response.evidence;
    let cause = evidence
        .cause
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let generation = evidence
        .process
        .start_time_monotonic_ns
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    let signal_code = evidence
        .linux
        .signal_code
        .map_or_else(|| "unavailable".to_owned(), |value| value.to_string());
    vec![
        "RETAINED FAULT PROJECTION".to_owned(),
        "Revalidated, opt-in local metadata; not the canonical event or a full crash record."
            .to_owned(),
        format!("Alert: {}", safe(&evidence.alert_id)),
        format!("Cited source: {} ({:?})", safe(&evidence.event_id), evidence.role),
        format!(
            "Observed: {} | evidence {}",
            timestamp::local_datetime(evidence.timestamp.observed_unix_ns / 1_000_000),
            evidence.evidence
        ),
        format!("Fault: {} | cause {cause}", evidence.fault),
        format!(
            "Process: PID {} | start monotonic ns {generation} | TID {}",
            evidence.process.pid, evidence.linux.tid
        ),
        format!(
            "Signal: {} | code {signal_code} | raw exit {} | core flag {}",
            evidence.linux.signal,
            evidence.linux.raw_exit_code,
            evidence.linux.core_dump_flag
        ),
        format!(
            "Logical expiry: {} (exclusive)",
            timestamp::local_datetime(evidence.retain_until_unix_ms)
        ),
        "No fault address, register, stack, process-memory content or malicious-intent verdict is retained here."
            .to_owned(),
    ]
}

fn evidence_explanation(alert: &SecurityAlert) -> Vec<String> {
    crate::evidence_story::lines(alert)
        .into_iter()
        .map(|line| format!("  {}", safe(&line)))
        .collect()
}

fn detail_lines_with_ids(response: &AlertDetailResponse, show_evidence_ids: bool) -> Vec<String> {
    let alert = &response.alert;
    let mut lines = vec![
        "ALERT ASSESSMENT".to_owned(),
        format!(
            "Severity {} | confidence {} | risk score {}/100",
            alert.severity, alert.confidence, alert.risk.score
        ),
        format!(
            "Rule: {}{}",
            safe(&alert.rule_name),
            if alert.test { " [TEST]" } else { "" }
        ),
        format!(
            "Observed: {}",
            timestamp::local_datetime(alert.timestamp_unix_ms)
        ),
        format!(
            "PID {} | {}",
            alert.process.pid,
            alert.process.start_time_monotonic_ns.map_or_else(
                || "generation unavailable".to_owned(),
                |value| format!("start monotonic ns {value}")
            )
        ),
    ];

    lines.extend([
        "WHY FLAGGED".to_owned(),
        safe(&alert.rationale),
        String::new(),
        "WHAT THE RULE LINKED".to_owned(),
    ]);
    lines.extend(evidence_explanation(alert));
    lines.extend([
        String::new(),
        format!("Category: {}", alert.behavior_category),
        format!(
            "Process label: {}",
            safe(alert.process.executable.as_deref().unwrap_or("unavailable"))
        ),
        "Label provenance is not encoded; arguments are a separate opt-in observation.".to_owned(),
        if response.process_lifetime_only {
            "Detail served from current agent memory; this does NOT prove persistence.".to_owned()
        } else {
            "Detail served from the separately opted-in local alert store.".to_owned()
        },
        String::new(),
        "Description:".to_owned(),
        safe(&alert.description),
        String::new(),
    ]);
    if let Some(observation) = &response.process_arguments {
        lines.push(format!(
            "EXEC-TIME ARGUMENTS (sensitive, memory-only) | exec ID {} | {}",
            observation.self_exec_id,
            if observation.truncated {
                "truncated"
            } else {
                "complete"
            }
        ));
        if observation.arguments.is_empty() {
            lines.push("  No complete UTF-8 argument fit within the capture limit.".to_owned());
        }
        for (index, argument) in observation.arguments.iter().enumerate() {
            lines.push(format!(
                "  argv[{index}] {}",
                safe(&serde_json::to_string(argument).unwrap_or_default())
            ));
        }
        lines.push("Matched to this process generation before the alert source event; not a child command.".to_owned());
    } else {
        lines.push(
            "Exec-time arguments: no exact pre-alert match available. This does not establish whether capture is enabled; check Overview > detailed status."
                .to_owned(),
        );
    }
    lines.push(format!(
        "Risk factors (model {}):",
        alert.risk.model_version
    ));
    lines.push("Risk score prioritizes review; it does not change alert severity.".to_owned());
    for factor in &alert.risk.factors {
        lines.push(format!(
            "  {:?}: {:+} | {}",
            factor.kind,
            factor.points,
            safe(&factor.reason)
        ));
    }
    lines.push(String::new());
    lines.push("AUDIT REFERENCES".to_owned());
    lines.push(format!("Alert ID: {}", safe(&alert.alert_id)));
    lines.push(format!("Rule ID: {}", safe(&alert.rule_id)));
    lines.push(format!("Observed unix ms: {}", alert.timestamp_unix_ms));
    lines.push(
        "Cited event meanings are detector summaries; source-event bodies are unavailable."
            .to_owned(),
    );
    for evidence in &alert.evidence {
        let marker = crate::evidence_story::step_number(alert, &evidence.event_id)
            .map_or_else(String::new, |number| format!(" #{number:02}"));
        let description = crate::evidence_story::step_description(alert, &evidence.event_id)
            .map_or_else(
                || "Cited source event (description unavailable)".to_owned(),
                |(label, relation)| format!("{label} [{relation}]"),
            );
        lines.push(format!("  {:?}{marker}: {description}", evidence.role));
        if show_evidence_ids {
            lines.push(format!("    Event ID: {}", safe(&evidence.event_id)));
        }
    }
    lines.push(if show_evidence_ids {
        "Press v to hide exact source-event IDs.".to_owned()
    } else {
        "Press v to show exact source-event IDs for correlation.".to_owned()
    });
    if alert
        .evidence
        .iter()
        .filter(|item| item.event_id.starts_with("fault:"))
        .count()
        == 1
    {
        lines.push(
            "Press e for the exact cited fault's minimized metadata, if separately opted in and retained."
                .to_owned(),
        );
    }
    lines.push(
        "Confidence describes rule evidence; malicious intent remains a separate question."
            .to_owned(),
    );
    lines
}

fn unavailable_reason(reason: FeatureUnavailableReason) -> &'static str {
    match reason {
        FeatureUnavailableReason::ProcessNotObserved => "process not observed",
        FeatureUnavailableReason::GenerationMismatch => "generation mismatch",
        FeatureUnavailableReason::GenerationUnavailable => "generation unavailable",
        FeatureUnavailableReason::EvidenceUnavailable => "required evidence unavailable",
        FeatureUnavailableReason::AncestryIncomplete => "ancestry incomplete",
        FeatureUnavailableReason::EvidenceTruncated => "evidence truncated",
        FeatureUnavailableReason::NoQualifyingEvidence => "no qualifying source retained",
        FeatureUnavailableReason::BaselineUnavailable => "local baseline unavailable",
    }
}

fn ancestry_lines(app: &App) -> Vec<String> {
    let Some(requested) = &app.ancestry_process else {
        return vec!["No exact process generation selected.".to_owned()];
    };
    let mut lines = vec![
        format!(
            "Requested PID {} | start monotonic ns {}",
            requested.pid, requested.start_time_monotonic_ns
        ),
        "Read-only sequential graph queries; not an atomic snapshot or complete process census."
            .to_owned(),
        "Parent links require exact fork-time generations; PID-only joins are refused.".to_owned(),
        "No source-event bodies or incident verdict are retrieved here.".to_owned(),
    ];
    let Some(chain) = &app.ancestry else {
        lines.push("Exact ancestry pending or unavailable; none inferred.".to_owned());
        return lines;
    };
    lines.push(format!(
        "Verified links: {} | maximum 8 ancestors",
        chain.entries.len().saturating_sub(1)
    ));
    lines.push(if chain.exit_telemetry_available {
        "Exit telemetry available; no observed exit is not proof of liveness.".to_owned()
    } else {
        "Exit telemetry unavailable; liveness cannot be established.".to_owned()
    });
    for (depth, entry) in chain.entries.iter().enumerate() {
        let indent = "  ".repeat(depth);
        let role = if depth == 0 {
            "SUBJECT".to_owned()
        } else {
            format!("ANCESTOR {depth}")
        };
        lines.push(format!(
            "{indent}{role}  PID {} @ {}",
            entry.process.pid, entry.process.start_time_monotonic_ns
        ));
        match (entry.command.as_deref(), entry.user_id.as_deref()) {
            (None, None) => lines.push(format!(
                "{indent}  Identity only: execution command and user were not observed"
            )),
            (command, user) => lines.push(format!(
                "{indent}  command: {} | execution user: {}",
                command.map_or_else(|| "not observed".to_owned(), safe),
                user.map_or_else(|| "not observed".to_owned(), safe)
            )),
        }
        if depth + 1 == chain.entries.len() {
            lines.push(
                match (entry.parent_pid, entry.parent_start_time_monotonic_ns) {
                    (Some(pid), Some(start)) if pid != 0 && start != 0 => {
                        format!("{indent}  Next parent: PID {pid} @ {start}")
                    }
                    (Some(pid), _) if pid != 0 => {
                        format!("{indent}  Next parent: PID {pid}; generation not verified")
                    }
                    _ => format!("{indent}  Older parent identity not verified"),
                },
            );
        }
        if depth == 0 {
            lines.push(entry.exit_observed_unix_ns.map_or_else(
                || "  matching exit: not retained; liveness unproven".to_owned(),
                |time| format!("  matching exit observed unix ns: {time}"),
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!("Ancestry stops: {}", chain.stop.label()));
    lines
}

fn established_feature_value(observation: &FeatureObservation) -> Option<String> {
    Some(match observation {
        FeatureObservation::Binary { value } => value.to_string(),
        FeatureObservation::Categorical { value } => safe(value),
        FeatureObservation::Count { value } => value.to_string(),
        FeatureObservation::NormalizedContinuous { value_basis_points } => format!(
            "{}.{:04} normalized",
            value_basis_points / NORMALIZED_FEATURE_SCALE,
            value_basis_points % NORMALIZED_FEATURE_SCALE
        ),
        FeatureObservation::Unavailable { .. } => return None,
    })
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FeatureGroup {
    Lineage,
    Files,
    Privilege,
    Network,
    LocalHistory,
    Executable,
    MemoryAccess,
    Faults,
}

impl FeatureGroup {
    const ALL: [Self; 8] = [
        Self::Lineage,
        Self::Files,
        Self::Privilege,
        Self::Network,
        Self::LocalHistory,
        Self::Executable,
        Self::MemoryAccess,
        Self::Faults,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Lineage => "LINEAGE & LIFETIME",
            Self::Files => "FILES & PERSISTENCE",
            Self::Privilege => "IDENTITY & PRIVILEGE",
            Self::Network => "NETWORK",
            Self::LocalHistory => "LOCAL HISTORY & RARITY",
            Self::Executable => "EXECUTABLE & HARDENING",
            Self::MemoryAccess => "MEMORY & PROCESS ACCESS",
            Self::Faults => "FAULTS & CHAIN EVIDENCE",
        }
    }
}

// Exhaustive matching makes a new schema feature an explicit presentation choice.
const fn feature_group(name: ProcessFeatureName) -> FeatureGroup {
    use ProcessFeatureName as Name;
    match name {
        Name::ParentIsWebserver
        | Name::AncestorIsWebserver
        | Name::SpawnedByShell
        | Name::ProcessTreeDepth
        | Name::ProcessLifetimeMs
        | Name::RetainedExecutedChildren => FeatureGroup::Lineage,
        Name::FilesWritten
        | Name::CreatedSystemdUnit
        | Name::ModifiedCron
        | Name::ModifiedAuthorizedKeys => FeatureGroup::Files,
        Name::PrivilegeChangeFlag
        | Name::PrivilegeMediatorFlag
        | Name::BecameRootFlag
        | Name::PrivilegeOperationWithoutTtyFlag => FeatureGroup::Privilege,
        Name::ExternalNetworkConnection
        | Name::DestinationSeenBefore
        | Name::DestinationPortRare
        | Name::NetworkDestinationRarity => FeatureGroup::Network,
        Name::ParentChildSeenBefore
        | Name::ParentChildRarity
        | Name::ProcessPathRarity
        | Name::UncommonUserFlag
        | Name::PrivilegeTargetUserRarity => FeatureGroup::LocalHistory,
        Name::ExecutableInTmp
        | Name::ExecutableInDevShm
        | Name::ExecutablePositionIndependent
        | Name::ExecutableStackRequested
        | Name::RuntimeExecutableStack
        | Name::ExecutableRelro
        | Name::MemfdMainExecutable
        | Name::DeletedFileMainExecutable => FeatureGroup::Executable,
        Name::AnonymousExecutableMemory
        | Name::WritableAndExecutableMemory
        | Name::WritableToExecutableTransition
        | Name::MemfdExecutableMapping
        | Name::DeletedFileExecutableMapping
        | Name::CrossProcessAccessFlag
        | Name::CrossProcessAccessMechanism => FeatureGroup::MemoryAccess,
        Name::SelectedFatalProcessFault
        | Name::ControlProtectionFault
        | Name::ExploitChainEvidenceFamilyCount => FeatureGroup::Faults,
    }
}

fn compact_line(value: String, width: u16) -> String {
    let limit = usize::from(width.saturating_sub(2));
    if value.chars().count() <= limit {
        return value;
    }
    if limit == 0 {
        return String::new();
    }
    let mut result = value.chars().take(limit - 1).collect::<String>();
    result.push('…');
    result
}

fn feature_lines(app: &App, width: u16) -> Vec<String> {
    let Some(requested) = &app.feature_process else {
        return vec!["No exact process generation selected.".to_owned()];
    };
    let mut lines = vec![
        if width < 72 {
            compact_line(
                format!(
                    "PID {} @ {} (monotonic ns)",
                    requested.pid, requested.start_time_monotonic_ns
                ),
                width,
            )
        } else {
            format!(
                "Requested PID {} | start monotonic ns {}",
                requested.pid, requested.start_time_monotonic_ns
            )
        },
        if width < 72 {
            "Read-only; not a timeline or verdict.".to_owned()
        } else {
            "Read-only retained metadata; not a complete activity timeline or malware verdict."
                .to_owned()
        },
        if width < 72 {
            "Esc back | r rechecks exact process".to_owned()
        } else {
            match app.view {
                View::Alerts => "Esc returns to the alert; r retries this exact-generation query.",
                View::Processes => {
                    "Esc returns to the process list; r retries this exact-generation query."
                }
                View::Overview => "Esc returns to the prior view; r retries this query.",
                View::Health => "Esc returns to health; r retries this query.",
                View::Defense => "Esc returns to Defense; r retries this query.",
            }
            .to_owned()
        },
    ];
    let Some(response) = &app.features else {
        lines.push("Exact process features pending or unavailable; none inferred.".to_owned());
        return lines;
    };
    let (known, unavailable) = response.vector.values.iter().fold((0, 0), |counts, value| {
        if matches!(value.observation, FeatureObservation::Unavailable { .. }) {
            (counts.0, counts.1 + 1)
        } else {
            (counts.0 + 1, counts.1)
        }
    });
    lines.push(if width < 72 {
        format!(
            "Schema {} | known {} | missing {}",
            response.vector.schema_version, known, unavailable
        )
    } else {
        format!(
            "Feature schema {} | known {} | unavailable {}",
            response.vector.schema_version, known, unavailable
        )
    });
    let local_history = rarity_context::coverage(&response.vector.values);
    if width < 72 {
        lines.push(compact_line(
            format!(
                "Host history: {}/{} rarity values known",
                local_history.available, local_history.total
            ),
            width,
        ));
        lines.push(compact_line(
            "Frequency context; not a threat or ML score.".to_owned(),
            width,
        ));
    } else {
        lines.push(format!(
            "Local history: {}/{} rarity observations available | descriptive frequency, not a threat or ML score",
            local_history.available, local_history.total
        ));
    }
    lines.push(if width < 72 {
        compact_line(
            format!(
                "View: {} | f changes display only",
                app.feature_display.label()
            ),
            width,
        )
    } else {
        format!(
            "Feature view: {} | f cycles display only; no new evidence queried",
            app.feature_display.label()
        )
    });
    if app.feature_display == FeatureDisplay::Triage {
        lines.push(if width < 72 {
            compact_line(
                "Missing is not false. f opens full detail.".to_owned(),
                width,
            )
        } else {
            "Missing is not false or an all-clear. f opens the full source-linked view.".to_owned()
        });
        lines.push(String::new());
        lines.push("ESTABLISHED VALUES".to_owned());
        if known == 0 {
            lines.push("No feature values established for this process generation.".to_owned());
        }
        for group in FeatureGroup::ALL {
            let values: Vec<_> = response
                .vector
                .values
                .iter()
                .filter(|value| {
                    feature_group(value.name) == group
                        && established_feature_value(&value.observation).is_some()
                })
                .collect();
            if values.is_empty() {
                continue;
            }
            lines.push(format!("{} ({})", group.label(), values.len()));
            for value in values {
                let label = safe(&value.name.to_string().replace('_', " "));
                if let Some(display) = established_feature_value(&value.observation) {
                    lines.push(compact_line(format!("  {label}: {display}"), width));
                }
            }
        }
        lines.push(String::new());
        lines.push("NOT ESTABLISHED".to_owned());
        if unavailable == 0 {
            lines.push("No missing values in this retained vector.".to_owned());
        }
        for (reason, explanation) in [
            (
                FeatureUnavailableReason::AncestryIncomplete,
                "older parent not verified",
            ),
            (
                FeatureUnavailableReason::EvidenceTruncated,
                "older evidence omitted",
            ),
            (
                FeatureUnavailableReason::GenerationMismatch,
                "PID generation changed",
            ),
            (
                FeatureUnavailableReason::GenerationUnavailable,
                "exact generation missing",
            ),
            (
                FeatureUnavailableReason::ProcessNotObserved,
                "generation not retained",
            ),
            (
                FeatureUnavailableReason::BaselineUnavailable,
                "no usable comparison",
            ),
            (
                FeatureUnavailableReason::NoQualifyingEvidence,
                "absence unproven",
            ),
            (
                FeatureUnavailableReason::EvidenceUnavailable,
                "exact cause not recorded",
            ),
        ] {
            let count = response.vector.values.iter().filter(|value| {
                matches!(value.observation, FeatureObservation::Unavailable { reason: value_reason } if value_reason == reason)
            }).count();
            if count != 0 {
                let item = format!("  {} ({count})", unavailable_reason(reason));
                lines.push(if width < 72 {
                    compact_line(item, width)
                } else {
                    compact_line(format!("{item} — {explanation}"), width)
                });
            }
        }
        return lines;
    }
    lines.push("Source IDs are references; their event bodies are not retrieved here.".to_owned());
    if app.feature_display != FeatureDisplay::Unavailable {
        lines.push(String::new());
        lines.push("KNOWN FEATURES".to_owned());
        if known == 0 {
            lines.push("No known feature values in this retained vector.".to_owned());
        }
        for group in FeatureGroup::ALL {
            let values: Vec<_> = response
                .vector
                .values
                .iter()
                .filter(|value| {
                    feature_group(value.name) == group
                        && !matches!(value.observation, FeatureObservation::Unavailable { .. })
                })
                .collect();
            if values.is_empty() {
                continue;
            }
            lines.push(format!("{} ({})", group.label(), values.len()));
            for value in values {
                let label = safe(&value.name.to_string().replace('_', " "));
                let Some(display) = established_feature_value(&value.observation) else {
                    continue;
                };
                lines.push(format!("  {label}: {display}"));
                for evidence in &value.evidence {
                    lines.push(match evidence {
                        FeatureEvidence::Event { event_id } => {
                            format!("    source event: {}", safe(event_id))
                        }
                        FeatureEvidence::Process { process } => format!(
                            "    source process: PID {} @ {}",
                            process.pid,
                            process.start_time_monotonic_ns.map_or_else(
                                || "generation unavailable".to_owned(),
                                |n| n.to_string()
                            )
                        ),
                    });
                }
            }
        }
    }
    if app.feature_display != FeatureDisplay::Known {
        lines.push(String::new());
        lines.push("UNAVAILABLE FEATURES".to_owned());
        if unavailable == 0 {
            lines.push("No unavailable feature values in this retained vector.".to_owned());
        }
        for group in FeatureGroup::ALL {
            let values: Vec<_> = response
                .vector
                .values
                .iter()
                .filter(|value| {
                    feature_group(value.name) == group
                        && matches!(value.observation, FeatureObservation::Unavailable { .. })
                })
                .collect();
            if values.is_empty() {
                continue;
            }
            lines.push(format!("{} ({})", group.label(), values.len()));
            for value in values {
                if let FeatureObservation::Unavailable { reason } = value.observation {
                    lines.push(format!(
                        "  {}: {}",
                        safe(&value.name.to_string().replace('_', " ")),
                        unavailable_reason(reason)
                    ));
                }
            }
        }
    }
    lines
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PaneMode {
    Columns,
    Stacked,
    Focused,
}

fn pane_areas(area: Rect) -> (PaneMode, Rect, Option<Rect>) {
    if area.width >= 96 && area.height >= 8 {
        let columns = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(48),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(area);
        (PaneMode::Columns, columns[0], Some(columns[2]))
    } else if area.width >= 60 && area.height >= 14 {
        // Leave enough room to show the selected alert's reason at medium widths.
        let list_height = area.height.saturating_sub(8).max(4);
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(list_height),
                Constraint::Length(1),
                Constraint::Min(1),
            ])
            .split(area);
        (PaneMode::Stacked, rows[0], Some(rows[2]))
    } else {
        (PaneMode::Focused, area, None)
    }
}

pub(super) fn alert_page_capacity(terminal_area: Rect) -> u16 {
    if terminal_area.width < 40 || terminal_area.height < 10 {
        return 1;
    }
    let body = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(terminal_area)[2];
    let (_, list, _) = pane_areas(body);
    list.height.saturating_sub(2).max(1)
}

fn stored_findings_available(app: &App) -> bool {
    matches!(app.source, super::model::AlertSource::Summaries)
        && app.alerts.as_ref().is_some_and(|page| page.rows.is_empty())
        && app
            .status
            .as_ref()
            .is_some_and(|s| s.local_alert_store.active && s.local_alert_store.records_retained > 0)
}

fn alerts(frame: &mut Frame, area: Rect, app: &App, colors: bool) {
    let (mode, list_area, preview_area) = pane_areas(area);
    let process_counts = app
        .alerts
        .as_ref()
        .map(|page| same_process_counts(&page.rows))
        .unwrap_or_default();
    let repeat_groups = app
        .alerts
        .as_ref()
        .map(|page| {
            super::file_activity::repeats(if page.original.is_empty() {
                &page.rows
            } else {
                &page.original
            })
        })
        .unwrap_or_default();
    let filters = format!(
        "Source {} | severity {} | rule {}{}",
        match app.source {
            super::model::AlertSource::Summaries => "summaries",
            super::model::AlertSource::Stored => "stored",
        },
        app.severity
            .map_or_else(|| "all".to_owned(), |value| value.to_string()),
        safe(app.rule.as_deref().unwrap_or("all")),
        app.process
            .as_ref()
            .map_or_else(String::new, |process| format!(
                " | PID {} @ {}",
                process.pid, process.start_time_monotonic_ns
            ))
    );
    let mut items = app.alerts.as_ref().map_or_else(Vec::new, |page| {
        page.rows
            .iter()
            .map(|row| {
                let severity = Span::styled(
                    short_severity(row.severity),
                    severity_style(row.severity, colors),
                );
                let rule_score = Span::styled(
                    format!(" {:>3} ", row.risk_score),
                    Style::default().add_modifier(Modifier::BOLD),
                );
                let related_count = exact_process_key(row)
                    .and_then(|key| process_counts.get(&key).copied())
                    .unwrap_or(0);
                let related = Span::styled(
                    if let Some(group) = repeat_groups
                        .iter()
                        .find(|g| g.members.iter().any(|a| a.alert_id == row.alert_id))
                    {
                        format!("×{} ", group.members.len())
                    } else if related_count > 1 {
                        format!("↔{related_count} ")
                    } else {
                        String::new()
                    },
                    tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                );
                let time = Span::styled(
                    format!("{} ", timestamp::local_inbox_minute(row.timestamp_unix_ms)),
                    tone(Tone::Muted, colors),
                );
                let rule = Span::styled(
                    safe(if app.group_file_repeats && app.package_group.is_none() {
                        repeat_groups
                            .iter()
                            .find(|g| g.members.iter().any(|a| a.alert_id == row.alert_id))
                            .and_then(|g| g.maintenance.as_deref())
                            .unwrap_or(&row.rule_name)
                    } else {
                        &row.rule_name
                    }),
                    Style::default().add_modifier(Modifier::BOLD),
                );
                let mut spans = vec![severity, rule_score];

                spans.extend([related, time, rule]);
                ListItem::new(Line::from(spans))
            })
            .collect::<Vec<_>>()
    });
    let has_alerts = !items.is_empty();
    if !has_alerts {
        items.push(ListItem::new(if stored_findings_available(app) {
            "m: open stored alerts"
        } else if app.alerts.is_some() {
            "No matching alerts on this page."
        } else {
            "Awaiting alert page; no data invented."
        }));
    }
    let mut state = ListState::default().with_selected(has_alerts.then_some(app.selected));
    let retention = app
        .alerts
        .as_ref()
        .map_or("SCOPE PENDING", |page| page.retention.label());
    let title = if app.package_group.is_some() {
        format!("Package findings · {retention}")
    } else if app.showing_related_alerts() {
        format!("Related alerts · {retention}")
    } else {
        format!("Alert inbox · {retention}")
    };
    let inbox_block = block(&title, colors);
    let inbox_inner = inbox_block.inner(list_area);
    frame.render_stateful_widget(
        List::new(items)
            .block(inbox_block)
            .highlight_symbol("> ")
            .highlight_style(selected_style(colors)),
        list_area,
        &mut state,
    );
    // Ratatui applies the selected-row style after item spans. Restore the
    // severity badge so selecting an alert cannot erase its category cue.
    if let Some((selected, row)) = app
        .alerts
        .as_ref()
        .and_then(|page| page.rows.get(app.selected))
        .map(|row| row.severity)
        .zip(app.selected.checked_sub(state.offset()))
        .filter(|(_, row)| *row < usize::from(inbox_inner.height) && inbox_inner.width > 2)
    {
        let severity = selected;
        frame.render_widget(
            Paragraph::new(Span::styled(
                short_severity(severity),
                severity_style(severity, colors),
            )),
            Rect {
                x: inbox_inner.x + 2,
                y: inbox_inner.y + row as u16,
                width: (short_severity(severity).len() as u16).min(inbox_inner.width - 2),
                height: 1,
            },
        );
    }
    let Some(preview_area) = preview_area else {
        return;
    };
    let mut lines = vec![filters];
    if app.showing_related_alerts() {
        lines.push(
            "Only matching alerts; not a full evidence timeline or source-event view.".to_owned(),
        );
    }
    if mode != PaneMode::Stacked {
        lines.push(format!(
            "Live page, not a snapshot | sort this page: {}",
            app.order.label()
        ));
    }
    if let Some(page) = &app.alerts {
        if mode != PaneMode::Stacked {
            lines.push(safe(&page.scope));
        }
        if let Some(row) = page.rows.get(app.selected) {
            if let Some(group) = repeat_groups
                .iter()
                .find(|g| g.members.iter().any(|a| a.alert_id == row.alert_id))
            {
                let first = group
                    .members
                    .iter()
                    .map(|a| a.timestamp_unix_ms)
                    .min()
                    .unwrap_or(0);
                let last = group
                    .members
                    .iter()
                    .map(|a| a.timestamp_unix_ms)
                    .max()
                    .unwrap_or(0);
                if let Some(label) = &group.maintenance {
                    lines.push(format!(
                        "{label} · {} original findings",
                        group.members.len()
                    ));
                    #[cfg(target_os = "linux")]
                    {
                        let book = crate::maintenance_transaction::presentation::annotations();
                        let files: std::collections::BTreeSet<_> = group
                            .members
                            .iter()
                            .filter_map(|m| {
                                book.get(&m.alert_id)
                                    .and_then(|a| a.package_file.as_deref())
                            })
                            .collect();
                        if app.group_file_repeats && app.package_group.is_none() {
                            lines.extend(files.into_iter().map(safe));
                        } else if let Some(file) = book
                            .get(&row.alert_id)
                            .and_then(|a| a.package_file.as_deref())
                        {
                            lines.push(safe(file));
                        }
                    }
                    lines.push(
                        if app.group_file_repeats
                            && app.package_group.is_none()
                            && label.starts_with("Package maintenance")
                        {
                            "Enter expands package findings. z toggles original findings."
                        } else {
                            "Enter opens the selected finding. z toggles original findings."
                        }
                        .into(),
                    );
                } else {
                    lines.extend([format!("REPEATED FILE CHANGE · {} findings on this loaded page",group.members.len()),
                    format!("First {} | Last {}",timestamp::local_datetime(first),timestamp::local_datetime(last)),
                    "Same observed execution and file object within a five-minute bucket; package transaction unverified.".into(),
                    "z expands/groups originals; Enter opens the selected original finding. Rate-limited findings are excluded.".into(),String::new()]);
                }
            }
            let related_count = exact_process_key(row)
                .and_then(|key| process_counts.get(&key).copied())
                .unwrap_or(0);
            if related_count > 1 {
                lines.push(format!(
                    "↔{related_count}: {related_count} alerts share this process on this page; g queries retained alerts. Not proof of one action."
                ));
            }
            lines.extend(if mode == PaneMode::Stacked {
                stacked_summary(row)
            } else {
                summary(row)
            });
        } else {
            lines.push("No matching alerts on this page.".to_owned());
            if stored_findings_available(app) {
                lines.push("Press m to browse full alerts saved across agent restarts.".to_owned());
            }
        }
    } else {
        lines.push("Awaiting alert page; no data invented.".to_owned());
    }
    text(
        frame,
        preview_area,
        "Alert preview · PgDn scroll",
        lines,
        app.scroll,
        colors,
    );
}

fn processes(frame: &mut Frame, area: Rect, app: &App, colors: bool) {
    let (mode, list_area, preview_area) = pane_areas(area);
    let mut items =
        app.processes.as_ref().map_or_else(Vec::new, |page| {
            page.page
                .nodes
                .iter()
                .map(|node| {
                    let command = safe(node.command.as_deref().unwrap_or(
                        if node.creation.is_some() {
                            "fork-only process"
                        } else {
                            "unavailable"
                        },
                    ));
                    if mode == PaneMode::Focused {
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!("PID {}  ", node.pid),
                                tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(command),
                        ]))
                    } else {
                        ListItem::new(Line::from(vec![
                            Span::styled(
                                format!("PID {}  ", node.pid),
                                tone(Tone::Accent, colors).add_modifier(Modifier::BOLD),
                            ),
                            Span::raw(command),
                            Span::raw(node.parent_pid.map_or_else(
                                || "  · parent unavailable".to_owned(),
                                |pid| format!("  · parent {pid}"),
                            )),
                        ]))
                    }
                })
                .collect::<Vec<_>>()
        });
    let has_processes = !items.is_empty();
    if !has_processes {
        items.push(ListItem::new(if app.processes.is_some() {
            "No observed processes on this page."
        } else {
            "Awaiting process page."
        }));
    }
    let mut state = ListState::default().with_selected(has_processes.then_some(app.selected));
    frame.render_stateful_widget(
        List::new(items)
            .block(block(
                if mode == PaneMode::Focused {
                    "Observed processes | Enter alerts"
                } else {
                    "Observed processes"
                },
                colors,
            ))
            .highlight_symbol("> ")
            .highlight_style(selected_style(colors)),
        list_area,
        &mut state,
    );
    let Some(preview_area) = preview_area else {
        return;
    };
    let mut lines = vec![
        "Retained observed graph, NOT a complete host process census.".to_owned(),
        "Live PID ordering, not a snapshot. n/p pages; Enter exact-generation alerts.".to_owned(),
    ];
    if let Some(page) = &app.processes {
        lines.push(format!(
            "Offset {} | {} returned / {} scoped | {} retained",
            page.page.offset,
            page.page.returned_nodes,
            page.page.scoped_nodes,
            page.page.retained_nodes
        ));
        lines.push(format!(
            "Response evidence truncated: {}",
            page.page.evidence_truncated
        ));
        if let Some(node) = page.page.nodes.get(app.selected) {
            lines.extend([
                format!(
                    "PID {} | command {}",
                    node.pid,
                    safe(
                        node.command
                            .as_deref()
                            .unwrap_or(if node.creation.is_some() {
                                "fork-only process"
                            } else {
                                "unavailable"
                            })
                    )
                ),
                format!(
                    "Start monotonic ns: {}",
                    node.start_time_monotonic_ns
                        .map_or_else(|| "unavailable".to_owned(), |n| n.to_string())
                ),
                format!(
                    "Parent PID: {} | start monotonic ns: {}",
                    node.parent_pid
                        .map_or_else(|| "unavailable".to_owned(), |n| n.to_string()),
                    node.parent_start_time_monotonic_ns
                        .map_or_else(|| "unavailable".to_owned(), |n| n.to_string())
                ),
                format!(
                    "Execution user: {}",
                    safe(node.user_id.as_deref().unwrap_or("unavailable"))
                ),
                format!(
                    "Exit observation: {}",
                    if node.exit_observed_unix_ns.is_some() {
                        "exit observed"
                    } else if page.exit_telemetry_available {
                        "no exit observed; not proof of current liveness"
                    } else {
                        "unavailable"
                    }
                ),
                format!(
                    "Network evidence retained {}/{} | truncated {}",
                    node.connections.len(),
                    node.network_connections_observed,
                    node.connections_truncated
                ),
                format!(
                    "File evidence retained {}/{} | truncated {}",
                    node.file_activities.len(),
                    node.file_activities_observed,
                    node.file_activities_truncated
                ),
                "This pane shows identity/ancestry and counts, not a complete activity graph."
                    .to_owned(),
            ]);
            let profile =
                profile_network_connections(&node.connections, node.network_connections_observed);
            if profile.sampled > 0 {
                lines.push(format!(
                    "Network sample: inbound {} | outbound {} | succeeded {} | failed {} | outcome unknown {}",
                    profile.inbound, profile.outbound, profile.succeeded,
                    profile.failed, profile.unknown_outcome,
                ));
                lines.push(format!(
                    "Remote peers in sample: {} addresses / {} endpoints | unavailable {}",
                    profile.distinct_remote_addresses,
                    profile.distinct_remote_endpoints,
                    profile.unknown_remote,
                ));
                for (endpoint, count) in &profile.top_remote_endpoints {
                    lines.push(format!(
                        "Remote {endpoint} | {count} observation(s) in sample"
                    ));
                }
                let completed: Vec<_> = node
                    .connections
                    .iter()
                    .filter_map(|connection| connection.flow.map(|flow| (connection, flow)))
                    .collect();
                lines.push(format!(
                    "TCP close summaries linked to retained connections: {}",
                    completed.len()
                ));
                for (connection, flow) in completed.iter().rev().take(5) {
                    let remote = match connection.direction {
                        darkaegis_events::NetworkDirection::Inbound => connection.source,
                        darkaegis_events::NetworkDirection::Outbound => {
                            Some(connection.destination)
                        }
                    };
                    lines.push(format!(
                        "TCP {} {} | {:.1} ms | sent ACKed {} B | received {} B",
                        connection.direction,
                        remote
                            .map_or_else(|| "peer unavailable".to_owned(), |peer| peer.to_string()),
                        flow.duration_ns as f64 / 1_000_000.0,
                        flow.tcp_bytes_acked,
                        flow.tcp_bytes_received,
                    ));
                }
                if node.connections_truncated || profile.observed_total > profile.sampled as u64 {
                    lines.push("Peer counts describe retained response only; older observations are omitted.".to_owned());
                }
            }
        } else {
            lines.push("No observed processes on this page.".to_owned());
        }
    } else {
        lines.push("Awaiting process page.".to_owned());
    }
    text(
        frame,
        preview_area,
        "Process identity / evidence limits",
        lines,
        app.scroll,
        colors,
    );
}
