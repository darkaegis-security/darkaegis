//! One-shot preview loaded by the normal reader. No background saves.
use super::model::{App, View};
use crate::evidence::{self, Options};
use crate::follow_up::{Bookmark, display_date};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind};
use darkaegis_evidence::Snapshot;

pub(super) struct Panel {
    pub book: Bookmark,
    pub options: Options,
    pub lines: Vec<String>,
    ready: Option<(Snapshot, String)>,
    confirm: bool,
    done: bool,
}
impl Panel {
    pub fn summary(&self) -> String {
        if self.done {
            return "Saved · keep the key separate".into();
        }
        if self.confirm {
            return "Save this exact preview? y confirms".into();
        }
        let on = |v| if v { "on" } else { "off" };
        format!(
            "{}d · activity {} · details {} · notes {} · inspect {}",
            self.options.days,
            on(self.options.activity),
            on(self.options.disclosure.details),
            on(self.options.disclosure.notes),
            on(self.options.inspect)
        )
    }
    pub fn footer(&self) -> String {
        if self.done {
            return "Esc back   ↑/↓ scroll   q quit".into();
        }
        if self.confirm {
            return "y save encrypted copy + separate key   Esc cancel".into();
        }
        "a activity  d details  n notes  i inspect  l lifetime\ns save  r reload  PgUp/Dn scroll  Esc back".into()
    }
    fn load(&mut self) {
        self.ready = None;
        self.confirm = false;
        self.lines = vec!["Reading selected evidence… Esc cancels.".into()];
    }
    pub fn receive(&mut self, result: Result<Snapshot, String>) {
        if self.done || self.ready.is_some() {
            return;
        }
        match result.and_then(|s| Ok((s.fingerprint()?, s))) {
            Ok((digest, snapshot)) => {
                self.lines=vec!["Review included records before saving. The key will be saved separately.".into(),
                    "d toggles names, paths, commands and IP addresses. n includes notes and response reasons.".into(),
                    "a toggles related activity. i requests a read-only live check. l changes the managed lifetime.".into(),
                    "Managed copies expire on the next local package operation after their deadline.".into(),
                    format!("Preview SHA-256  {digest}")];
                self.lines.extend(evidence::lines(&snapshot));
                self.ready = Some((snapshot, digest));
            }
            Err(e) => {
                self.lines = vec![evidence::safe(&e), "Use r to retry or Esc to leave.".into()]
            }
        }
    }
    fn save(&mut self) {
        self.confirm = false;
        let Some((s, hash)) = self.ready.take() else {
            return;
        };
        match evidence::save(s, &hash) {
            Ok(saved) => {
                self.done = true;
                self.lines = vec![
                    "Encrypted package saved.".into(),
                    evidence::safe(&saved.file.to_string_lossy()),
                    "Private key file".into(),
                    evidence::safe(&saved.key.to_string_lossy()),
                    "Transfer the key separately.".into(),
                    format!("SHA-256  {}", saved.receipt.sha256),
                    format!(
                        "Managed expiry  {}",
                        display_date(saved.receipt.expires_unix_ms)
                    ),
                    "Use dactl evidence show FILE --key KEY_FILE to review offline.".into(),
                ];
            }
            Err(err) => self.receive(Err(err)),
        }
    }
}
pub(super) fn key(app: &mut App, k: KeyEvent) -> Option<bool> {
    if app.evidence.is_none() {
        if k.code != KeyCode::Char('E')
            || k.kind != KeyEventKind::Press
            || app.view != View::Alerts
            || app.help
            || app.prompt.is_some()
            || app.follow_up.visible()
            || app.response_reason.is_some()
            || app.response_confirm
            || app.isolation_duration.is_some()
            || app.isolation_reason.is_some()
            || app.activity_process.is_some()
            || app.feature_process.is_some()
            || app.ancestry_process.is_some()
            || app.fault_evidence_id.is_some()
            || app.detail_id.is_none()
        {
            return None;
        }
        let Some(detail) = app
            .detail
            .as_ref()
            .filter(|v| Some(&v.alert.alert_id) == app.detail_id.as_ref())
        else {
            app.note = Some("Load the complete finding before exporting.".into());
            return Some(false);
        };
        let book = match Bookmark::save(&detail.alert, None, None) {
            Ok(book) => book,
            Err(e) => {
                app.note = Some(e);
                return Some(false);
            }
        };
        let mut p = Panel {
            book,
            options: Options::default(),
            lines: vec![],
            ready: None,
            confirm: false,
            done: false,
        };
        p.load();
        app.evidence = Some(p);
        app.changed();
        return Some(false);
    }
    let p = app.evidence.as_mut()?;
    match k.code {
        KeyCode::Char('q') => return Some(true),
        KeyCode::PageDown | KeyCode::Down | KeyCode::Char('j') => {
            app.scroll = app
                .scroll
                .saturating_add(if k.code == KeyCode::PageDown { 8 } else { 1 })
                .min(app.scroll_limit)
        }
        KeyCode::PageUp | KeyCode::Up | KeyCode::Char('k') => {
            app.scroll = app
                .scroll
                .saturating_sub(if k.code == KeyCode::PageUp { 8 } else { 1 })
        }
        KeyCode::Home => app.scroll = 0,
        KeyCode::End => app.scroll = app.scroll_limit,
        _ if k.kind != KeyEventKind::Press => {}
        KeyCode::Esc if p.confirm => p.confirm = false,
        KeyCode::Esc => {
            app.evidence = None;
            app.changed();
        }
        _ if p.done => {}
        KeyCode::Char('y') if p.confirm => {
            p.save();
            app.scroll = 0;
        }
        _ if p.confirm => p.confirm = false,
        KeyCode::Char('s') if p.ready.is_some() => p.confirm = true,
        KeyCode::Char(c @ ('r' | 'a' | 'd' | 'n' | 'i' | 'l')) => {
            match c {
                'd' => p.options.disclosure.details ^= true,
                'n' => p.options.disclosure.notes ^= true,
                'a' => {
                    p.options.activity ^= true;
                    if !p.options.activity {
                        p.options.inspect = false;
                    }
                }
                'i' => {
                    p.options.inspect ^= true;
                    if p.options.inspect {
                        p.options.activity = true;
                    }
                }
                'l' => {
                    p.options.days = match p.options.days {
                        1 => 7,
                        7 => 30,
                        30 => 90,
                        _ => 1,
                    }
                }
                _ => {}
            }
            p.load();
            app.changed();
        }
        _ => {}
    }
    Some(false)
}
