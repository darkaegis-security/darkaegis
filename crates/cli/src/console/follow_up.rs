//! Local follow-up controls share the existing console reader. Receipt lookup
//! only reads history and never opens a live response preview.
use super::model::{App, DetailSection, View};
use crate::follow_up::{Bookmark, NOTE_LIMIT, Receipts, Reference, Store, display_date, printable};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind};
use std::path::Path;

#[derive(Default)]
enum Screen {
    #[default]
    Hidden,
    List,
    Remove,
    Edit {
        original: Bookmark,
        existing: bool,
        draft: String,
    },
    Links {
        data: Option<Receipts>,
        index: usize,
    },
}
#[derive(Default)]
pub(super) struct Panel {
    pub socket: std::path::PathBuf,
    screen: Screen,
    items: Vec<Bookmark>,
    cursor: usize,
    feedback: String,
    pub resumed: Option<Bookmark>,
}

pub(super) fn receipts(socket: &Path, book: &Bookmark) -> Result<Receipts, String> {
    let detail = crate::client::show_alert(socket, &book.alert_id)?;
    book.verify(&detail.alert)?;
    Receipts::read(socket, &detail.alert, None)
}

fn choices(book: &Bookmark, data: &Receipts) -> Vec<Reference> {
    let mut rows = book.links.clone();
    for c in &data.items {
        if !rows.contains(&c.reference) {
            rows.push(c.reference.clone());
        }
    }
    rows
}

impl Panel {
    pub fn visible(&self) -> bool {
        !matches!(self.screen, Screen::Hidden)
    }
    pub fn pending(&self) -> Option<Bookmark> {
        if matches!(self.screen, Screen::Links { data: None, .. }) {
            self.items.get(self.cursor).cloned()
        } else {
            None
        }
    }
    pub fn received(&mut self, result: Result<Receipts, String>) {
        if let Screen::Links { data, .. } = &mut self.screen {
            *data = Some(result.unwrap_or_else(|_| Receipts {
                items: vec![],
                gaps: vec![
                "Original unavailable or changed. Only saved receipt references are shown.".into()
            ],
            }));
        }
    }
    fn load(&mut self, keep: Option<&str>) {
        self.screen = Screen::List;
        self.feedback.clear();
        self.items.clear();
        match Store::local(&self.socket).and_then(|store| store.list()) {
            Err(e) => self.feedback = e,
            Ok(items) => self.items = items,
        }
        self.cursor = keep
            .and_then(|id| self.items.iter().position(|b| b.alert_id == id))
            .unwrap_or(0);
    }
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.feedback.is_empty() {
            lines.push(self.feedback.clone());
        }
        if let Screen::Edit {
            existing, draft, ..
        } = &self.screen
        {
            lines.push(
                if *existing {
                    "Edit private handoff note"
                } else {
                    "Bookmark this finding"
                }
                .into(),
            );
            lines.push(format!(
                "{} / {NOTE_LIMIT} bytes · Leave blank for a bookmark only.",
                draft.len()
            ));
            lines.push(format!("{draft}▏"));
            lines.push("This note stays on this machine for this OS account until removed. Avoid sensitive data.".into());
            return lines;
        }
        let Some(book) = self.items.get(self.cursor) else {
            lines.push(
                "No saved follow-ups. Open a retained alert and press b to bookmark it.".into(),
            );
            return lines;
        };
        lines.push(format!(
            "{} of {} · {} · {}",
            self.cursor + 1,
            self.items.len(),
            book.rule_id,
            display_date(book.observed_ms)
        ));
        if let Screen::Links { data, index } = &self.screen {
            let Some(data) = data else {
                lines.push("Checking local receipt history…".into());
                return lines;
            };
            let rows = choices(book, data);
            if let Some(reference) = rows.get(*index) {
                let saved = book.links.contains(reference);
                lines.push(format!(
                    "{} of {} · {} · {}",
                    index + 1,
                    rows.len(),
                    if saved { "LINKED" } else { "Candidate" },
                    reference.kind.label()
                ));
                if let Some(c) = data.resolve(reference) {
                    lines.push(c.summary());
                } else {
                    lines.push("Original receipt unavailable or identity changed.".into());
                }
                lines.push(format!("Request {}", reference.request_id));
                lines.push(
                    if saved {
                        "Enter removes this link only."
                    } else {
                        "Enter links this response to the finding."
                    }
                    .into(),
                );
                lines.push("Process receipts match the exact generation. Network receipts describe the host on this boot. Confirm relevance before linking.".into());
            } else {
                lines.push("No matching retained response receipts.".into());
            }
            lines.extend(data.gaps.iter().cloned());
            return lines;
        }
        lines.push(format!("Alert {}", book.alert_id));
        if matches!(self.screen, Screen::Remove) {
            lines.push("Remove this local bookmark, its note and links? Original evidence stays with the agent. Press y to remove or Esc to cancel.".into());
        }
        lines.push(format!(
            "{} receipt links · Saved {}",
            book.links.len(),
            display_date(book.updated_ms)
        ));
        if !book.note.is_empty() {
            lines.push(format!("Note · {}", book.note));
        }
        lines.push(String::new());
        for (i, b) in self
            .items
            .iter()
            .enumerate()
            .skip(self.cursor.saturating_sub(2))
            .take(6)
        {
            lines.push(format!(
                "{} {} · {} · {}",
                if self.cursor == i { "›" } else { " " },
                b.rule_id,
                display_date(b.observed_ms),
                b.note.chars().take(48).collect::<String>()
            ));
        }
        lines
    }
    pub fn footer(&self) -> String {
        match self.screen {
            Screen::Hidden => "",
            Screen::List => {
                "↑↓ select  Enter resume  l receipts\nd remove  r reload  Esc back  q quit"
            }
            Screen::Remove => "y remove bookmark  Esc cancel",
            Screen::Edit { .. } => {
                "Enter save  Backspace edit  Esc cancel\nPgUp/PgDn scroll  Ctrl-C quit"
            }
            Screen::Links { .. } => {
                "↑↓ receipt  Enter link/unlink\nr reload  Esc bookmarks  q quit"
            }
        }
        .into()
    }
}

fn edit(app: &mut App) -> Result<(), String> {
    let alert = &app
        .detail
        .as_ref()
        .ok_or("Load full alert details before bookmarking.")?
        .alert;
    if app.detail_id.as_deref() != Some(&alert.alert_id) {
        return Err("Wait for this finding to load.".into());
    }
    let before = Store::local(&app.follow_up.socket)?
        .list()?
        .into_iter()
        .find(|b| b.alert_id == alert.alert_id);
    // Bind even a first save to the exact finding visible when editing began.
    // A pending reader reply may arrive while the operator is typing.
    let existing = before.is_some();
    let original = if let Some(book) = before {
        // Compare against the unchanged on-disk timestamp when committing.
        book.verify(alert)?;
        book
    } else {
        Bookmark::save(alert, None, None)?
    };
    app.follow_up.screen = Screen::Edit {
        existing,
        draft: original.note.clone(),
        original,
    };
    app.follow_up.feedback.clear();
    app.scroll = 0;
    Ok(())
}

fn commit(app: &mut App) -> Result<(), String> {
    let p = &mut app.follow_up;
    let Screen::Edit {
        original,
        existing,
        draft,
    } = &p.screen
    else {
        return Ok(());
    };
    let alert = &app
        .detail
        .as_ref()
        .ok_or("Full finding unavailable. Cancel and try again.")?
        .alert;
    let updated = Bookmark::save(alert, Some(original), Some(draft))?;
    Store::local(&p.socket)?.replace(existing.then_some(original), Some(&updated))?;
    if p.resumed.is_some() {
        p.resumed = Some(updated);
    }
    p.screen = Screen::Hidden;
    app.changed();
    app.note = Some("Saved locally. B opens follow-ups and receipt links.".into());
    Ok(())
}

fn toggle_link(p: &mut Panel) -> Result<(), String> {
    let Screen::Links {
        data: Some(data),
        index,
    } = &p.screen
    else {
        return Ok(());
    };
    let Some(old) = p.items.get(p.cursor) else {
        return Ok(());
    };
    let rows = choices(old, data);
    let Some(reference) = rows.get(*index) else {
        return Ok(());
    };
    let mut updated = old.clone();
    let message = if old.links.contains(reference) {
        updated.unlink(&reference.kind, &reference.request_id)?;
        "Removed the link. The response is unchanged."
    } else {
        if data.resolve(reference).is_none() {
            return Err("No unambiguous retained receipt.".into());
        }
        updated.link(reference)?;
        "Receipt linked locally."
    };
    Store::local(&p.socket)?.replace(Some(old), Some(&updated))?;
    let id = updated.alert_id.clone();
    p.load(Some(&id));
    p.feedback = message.into();
    Ok(())
}

pub(super) fn key(app: &mut App, key: KeyEvent) -> Option<bool> {
    if app.view != View::Alerts
        || app.help
        || app.prompt.is_some()
        || app.response_reason.is_some()
        || app.response_confirm
        || app.isolation_duration.is_some()
        || app.isolation_reason.is_some()
        || app.activity_process.is_some()
        || app.feature_process.is_some()
        || app.ancestry_process.is_some()
        || app.fault_evidence_id.is_some()
    {
        return None;
    }
    if !app.follow_up.visible() {
        if key.code == KeyCode::Esc && app.follow_up.resumed.is_some() {
            let id = app.follow_up.resumed.take().map(|b| b.alert_id);
            app.detail_id = None;
            app.detail = None;
            app.follow_up.load(id.as_deref());
            app.changed();
            return Some(false);
        }
        if key.code == KeyCode::Char('B')
            || key.code == KeyCode::Char('b') && app.detail_id.is_none()
        {
            app.follow_up.load(app.detail_id.as_deref());
            app.scroll = 0;
            app.note = None;
            return Some(false);
        }
        if key.code == KeyCode::Char('b') {
            if let Err(e) = edit(app) {
                app.note = Some(e);
            }
            return Some(false);
        }
        return None;
    }
    let p = &mut app.follow_up;
    match key.code {
        KeyCode::PageDown => {
            app.scroll = app.scroll.saturating_add(6).min(app.scroll_limit);
            return Some(false);
        }
        KeyCode::PageUp => {
            app.scroll = app.scroll.saturating_sub(6);
            return Some(false);
        }
        _ => {}
    }
    if let Screen::Edit { draft, .. } = &mut p.screen {
        match key.code {
            KeyCode::Esc => {
                p.screen = Screen::Hidden;
                app.changed();
            }
            KeyCode::Enter if key.kind == KeyEventKind::Press => {
                if let Err(e) = commit(app) {
                    app.follow_up.feedback = e;
                }
            }
            KeyCode::Backspace => {
                draft.pop();
            }
            KeyCode::Char(ch) if printable(ch) && draft.len() + ch.len_utf8() <= NOTE_LIMIT => {
                draft.push(ch)
            }
            _ => {}
        }
        return Some(false);
    }
    if key.code == KeyCode::Char('q') {
        return Some(true);
    }
    if !matches!(
        key.code,
        KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k')
    ) && key.kind != KeyEventKind::Press
    {
        return Some(false);
    }
    app.scroll = 0;
    let selected = p.items.get(p.cursor).cloned();
    match &mut p.screen {
        Screen::List => match key.code {
            KeyCode::Esc | KeyCode::Char('B') => {
                p.screen = Screen::Hidden;
                app.changed();
            }
            KeyCode::Char('r') => p.load(selected.as_ref().map(|b| b.alert_id.as_str())),
            KeyCode::Char('d') if selected.is_some() => p.screen = Screen::Remove,
            KeyCode::Char('l') if selected.is_some() => {
                p.screen = Screen::Links {
                    data: None,
                    index: 0,
                };
                p.feedback.clear();
                app.changed();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                p.cursor = (p.cursor + 1).min(p.items.len().saturating_sub(1))
            }
            KeyCode::Up | KeyCode::Char('k') => p.cursor = p.cursor.saturating_sub(1),
            KeyCode::Enter => {
                if let Some(book) = selected {
                    app.detail_id = Some(book.alert_id.clone());
                    app.detail = None;
                    app.detail_section = DetailSection::All;
                    app.package_evidence_lines.clear();
                    p.resumed = Some(book);
                    p.screen = Screen::Hidden;
                    app.changed();
                }
            }
            _ => {}
        },
        Screen::Remove => match key.code {
            KeyCode::Esc => p.screen = Screen::List,
            KeyCode::Char('y') => {
                if let Some(old) = selected {
                    match Store::local(&p.socket).and_then(|s| s.replace(Some(&old), None)) {
                        Ok(()) => {
                            if p.resumed
                                .as_ref()
                                .is_some_and(|b| b.alert_id == old.alert_id)
                            {
                                p.resumed = None;
                            }
                            p.load(None);
                            p.feedback = "Local bookmark removed.".into();
                        }
                        Err(e) => {
                            p.screen = Screen::List;
                            p.feedback = e;
                        }
                    }
                }
            }
            _ => {}
        },
        Screen::Links { data, index } => match key.code {
            KeyCode::Esc => {
                p.screen = Screen::List;
                app.changed();
            }
            KeyCode::Char('r') => {
                *data = None;
                *index = 0;
                app.changed();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let (Some(b), Some(d)) = (selected, data.as_ref()) {
                    *index = (*index + 1).min(choices(&b, d).len().saturating_sub(1));
                }
            }
            KeyCode::Up | KeyCode::Char('k') => *index = index.saturating_sub(1),
            KeyCode::Enter => {
                if let Err(e) = toggle_link(p) {
                    p.feedback = e;
                }
            }
            _ => {}
        },
        _ => {}
    }
    Some(false)
}
