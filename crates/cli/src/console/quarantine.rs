//! Defense file response panel. Keep file I/O on a separate worker.
use super::render::safe;
use crate::{client, quarantine::lines};
use crossterm::event::{KeyCode as K, KeyEvent, KeyModifiers};
use darkaegis_protocol::quarantine::{Action, CHECKS, Report};
use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout},
    style::{Color, Style},
    widgets::{Block, Borders, Paragraph, Wrap},
};
use std::{
    path::Path,
    sync::mpsc::{Receiver, TryRecvError, channel},
};
#[derive(Default)]
enum Mode {
    #[default]
    Browse,
    Path,
    Reason(bool),
    Review(Vec<String>),
    Confirm(Action),
}
#[derive(Default)]
pub(super) struct Panel {
    pub open: bool,
    report: Option<Report>,
    worker: Option<Receiver<Result<Report, String>>>,
    mode: Mode,
    text: String,
    note: String,
    scroll: u16,
    limit: u16,
}
impl Panel {
    fn send(&mut self, path: &Path, op: Action) {
        let path = path.to_owned();
        let (tx, rx) = channel();
        self.worker = Some(rx);
        self.mode = Mode::Browse;
        self.report = None;
        self.scroll = 0;
        self.note = "Waiting for the agent…".into();
        std::thread::spawn(move || {
            let _ = tx.send(client::quarantine(&path, op));
        });
    }
    pub fn poll(&mut self) -> bool {
        let Some(rx) = &self.worker else { return false };
        let result = match rx.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Err(_) => Err("Worker stopped. Refresh and verify before retrying.".into()),
            Ok(r) => r,
        };
        self.worker = None;
        self.note.clear();
        match result {
            Ok(r) => self.report = Some(r),
            Err(e) => self.note = safe(&e),
        }
        true
    }
    pub fn show(&mut self, path: &Path) {
        self.open = true;
        if self.worker.is_none() {
            self.send(path, Action::List { before: None });
        }
    }
    pub fn key(&mut self, k: KeyEvent, path: &Path) {
        let code = k.code;
        if code == K::Esc {
            if matches!(self.mode, Mode::Browse) {
                self.open = false
            }
            self.mode = Mode::Browse;
            self.text.clear();
            return;
        }
        if self.worker.is_some() {
            return;
        }
        if matches!(code, K::PageDown | K::PageUp) {
            self.scroll = if code == K::PageDown {
                self.scroll.saturating_add(5).min(self.limit)
            } else {
                self.scroll.saturating_sub(5)
            };
            return;
        }
        let ticket = self.report.as_ref().and_then(|r| r.ticket.clone());
        match &mut self.mode {
            Mode::Browse => {
                let selected = self.report.as_ref().and_then(|r| r.items.first());
                match code {
                    K::Char('i') => self.mode = Mode::Path,
                    K::Char('l') => self.send(path, Action::List { before: None }),
                    K::Char('n') => {
                        if let Some(next) = self.report.as_ref().and_then(|r| r.next.clone()) {
                            self.send(path, Action::List { before: Some(next) })
                        }
                    }
                    K::Char(c) if c.is_ascii_digit() => {
                        let index = (c as usize - '0' as usize + 9) % 10;
                        if let Some(item) = self.report.as_ref().and_then(|r| r.items.get(index)) {
                            self.send(
                                path,
                                Action::Check {
                                    id: item.id.clone(),
                                },
                            )
                        }
                    }
                    K::Char('v') => {
                        if let Some(item) = selected {
                            self.send(
                                path,
                                Action::Check {
                                    id: item.id.clone(),
                                },
                            )
                        }
                    }
                    K::Char('h') if ticket.is_some() && selected.is_none() => {
                        self.mode = Mode::Reason(false)
                    }
                    K::Char('r')
                        if ticket.is_some() && selected.is_some_and(|i| i.state == "held") =>
                    {
                        self.mode = Mode::Reason(true)
                    }
                    K::Char('s') if ticket.is_some() && selected.is_some_and(|i| !i.signed_off) => {
                        self.mode = Mode::Review(vec![])
                    }
                    K::Down => self.scroll = self.scroll.saturating_add(1).min(self.limit),
                    K::Up => self.scroll = self.scroll.saturating_sub(1),
                    _ => {}
                }
                if !matches!(self.mode, Mode::Browse) {
                    self.scroll = 0;
                    self.note.clear();
                }
            }
            Mode::Confirm(action) => {
                if code == K::Char('y') {
                    let op = action.clone();
                    self.send(path, op)
                }
            }
            mode => match code {
                K::Backspace => {
                    self.text.pop();
                }
                K::Char(c)
                    if !c.is_control()
                        && !k.modifiers.contains(KeyModifiers::CONTROL)
                        && self.text.len() + c.len_utf8()
                            <= if matches!(mode, Mode::Path) { 512 } else { 240 } =>
                {
                    self.text.push(c)
                }
                K::Enter if self.text.trim().len() >= 3 => {
                    let value = std::mem::take(&mut self.text);
                    match mode {
                        Mode::Path => self.send(path, Action::Inspect { path: value }),
                        Mode::Reason(restore) => {
                            if let Some(ticket) = ticket {
                                self.mode = Mode::Confirm(if *restore {
                                    Action::Restore {
                                        ticket,
                                        reason: value,
                                    }
                                } else {
                                    Action::Hold {
                                        ticket,
                                        reason: value,
                                    }
                                });
                            }
                        }
                        Mode::Review(fields) => {
                            fields.push(value);
                            if fields.len() == CHECKS.len() {
                                if let (Some(ticket), Ok(checks)) =
                                    (ticket, std::mem::take(fields).try_into())
                                {
                                    self.mode = Mode::Confirm(Action::SignOff {
                                        ticket,
                                        checks: Box::new(checks),
                                    })
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            },
        }
    }
    pub fn draw(&mut self, frame: &mut Frame) {
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(5)])
            .split(frame.area());
        let mut body = self.report.as_ref().map(lines).unwrap_or_default();
        if !self.note.is_empty() {
            body.insert(0, self.note.clone());
        }
        let help = match &self.mode {
            Mode::Browse => {
                let mut h = "i Inspect path   l Catalog   1–9/0 Verify item   n More   v Recheck"
                    .to_owned();
                if let Some(r) = self.report.as_ref().filter(|r| r.ticket.is_some()) {
                    h = if r.preview.is_some() {
                        "h Hold this file".into()
                    } else if r.items.first().is_some_and(|i| i.state == "held") {
                        "r Restore   s Review recovery".into()
                    } else {
                        "s Review recovery".into()
                    };
                    h.push_str("   ·   Review expires in 2 minutes   l Catalog");
                }
                h
            }
            Mode::Path => "Absolute file path".into(),
            Mode::Reason(restore) => format!(
                "Reason to {}",
                if *restore { "restore" } else { "quarantine" }
            ),
            Mode::Review(values) => format!(
                "{}/6  {} · observation or exception",
                values.len() + 1,
                CHECKS[values.len()]
            ),
            Mode::Confirm(op) => {
                let label = match op {
                    Action::Hold { reason, .. } => format!("Quarantine · {reason}"),
                    Action::Restore { reason, .. } => format!("Restore · {reason}"),
                    Action::SignOff { checks, .. } => {
                        for (key, v) in CHECKS.iter().zip(checks.iter()).rev() {
                            body.insert(0, format!("{key} · {v}"));
                        }
                        "Sign off recovery".into()
                    }
                    _ => String::new(),
                };
                body.insert(0, label);
                "y Confirm reviewed action   Esc Cancel".into()
            }
        };
        let text = body.iter().map(|s| safe(s)).collect::<Vec<_>>().join("\n");
        let pane = Paragraph::new(text).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(" DarkAegis / Defense / File quarantine ")
                .borders(Borders::ALL),
        );
        self.limit = pane
            .line_count(parts[0].width)
            .saturating_sub(parts[0].height as usize) as u16;
        self.scroll = self.scroll.min(self.limit);
        frame.render_widget(pane.scroll((self.scroll, 0)), parts[0]);
        let input = if matches!(self.mode, Mode::Browse | Mode::Confirm(_)) {
            String::new()
        } else {
            format!("   {}▏   Enter to continue", safe(&self.text))
        };
        frame.render_widget(
            Paragraph::new(format!("{help}{input}"))
                .wrap(Wrap { trim: false })
                .style(Style::default().fg(Color::Cyan))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" Esc Back   PgUp/PgDn Scroll "),
                ),
            parts[1],
        );
    }
}
