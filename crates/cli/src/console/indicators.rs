//! Explicit owner-initiated reads. No background scan or containment action.
use super::model::App;
use crate::{
    follow_up::{display_date, printable},
    indicators::{self, Summary, Watch},
};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind};
use darkaegis_protocol::{DigestCursor, DigestPage, DigestQuery};
use std::path::Path;

pub(super) enum ResultSet {
    Watches(Vec<Summary>),
    Matches(Box<DigestPage>),
}

pub(super) fn load(socket: &Path, query: Option<&DigestQuery>) -> Result<ResultSet, String> {
    if let Some(q) = query {
        return crate::client::query_digest(socket, q)
            .map(|page| ResultSet::Matches(Box::new(page)));
    }
    indicators::summaries(socket).map(ResultSet::Watches)
}

#[derive(Default)]
enum Input {
    #[default]
    None,
    Hash,
    Source,
    Reason,
    Hours,
    Remove,
}

#[derive(Default)]
pub(super) struct Panel {
    pub visible: bool,
    pub query: Option<DigestQuery>,
    watch: Option<Watch>,
    rows: Vec<Summary>,
    selected: usize,
    page: Option<Box<DigestPage>>,
    previous: Vec<Option<DigestCursor>>,
    input: Input,
    entry: String,
    source: String,
    reason: String,
    message: String,
}

impl Panel {
    pub fn received(&mut self, result: Result<ResultSet, String>) {
        match result {
            Ok(ResultSet::Watches(rows)) => {
                self.selected = self.selected.min(rows.len().saturating_sub(1));
                self.rows = rows;
            }
            Ok(ResultSet::Matches(page)) => self.page = Some(page),
            Err(e) => {
                self.rows.clear();
                self.page = None;
                self.message = e;
            }
        }
    }
    pub fn footer(&self) -> String {
        match self.input {
            Input::Remove => "y remove watch  Esc cancel · Evidence retention stays the same",
            Input::None if self.query.is_some() => {
                "n/p older/newer  + watch  / search  r refresh  PgDn scroll  Esc list"
            }
            Input::None => {
                "/ search SHA-256  ↑↓ select  Enter matches  d remove  r refresh  Esc exit"
            }
            _ => "Enter continue  Backspace edit  Esc cancel",
        }
        .into()
    }
    pub fn lines(&self) -> Vec<String> {
        let mut rows = Vec::new();
        if !self.message.is_empty() {
            rows.push(self.message.clone());
        }
        let prompt = match self.input {
            Input::None => None,
            Input::Hash => Some("SHA-256 (64 hex characters)"),
            Input::Source => Some("Watch source (1–120 bytes)"),
            Input::Reason => Some("Watch reason (1–500 bytes)"),
            Input::Hours => Some("Lifetime in hours (1–8760) · Enter saves watch"),
            Input::Remove => Some("Remove the selected watch? Press y to confirm."),
        };
        if let Some(label) = prompt {
            rows.push(label.into());
            rows.push(format!("> {}_", self.entry));
        }
        if let Some(q) = &self.query {
            rows.push(format!("SHA-256  {}", q.sha256));
            if let Some(p) = &self.page {
                rows.extend(indicators::lines(p, self.watch.as_ref()));
                if p.next.is_some() {
                    rows.push("More observations · n older".into());
                }
            }
        } else {
            rows.push(
                "Local watches · Advisory only · Read retained evidence on open or refresh".into(),
            );
            if self.rows.is_empty() {
                rows.push(
                    "Press / to search a file digest. Use + on its results to save a watch.".into(),
                );
            }
            for (index, row) in self.rows.iter().enumerate() {
                let w = &row.watch;
                let status = if row.error.is_some() {
                    "Unavailable".into()
                } else if let Some(last) = row.last_match_ms {
                    format!("Last match {}", display_date(last))
                } else if row.comparable {
                    "No retained match".to_owned()
                } else {
                    "No comparable evidence".to_owned()
                };
                rows.push(format!(
                    "{} {} · {} · {}{}",
                    if index == self.selected { ">" } else { " " },
                    row.state,
                    w.source,
                    status,
                    if row.incomplete {
                        " · partial coverage"
                    } else {
                        ""
                    }
                ));
                rows.push(format!("  {}", w.sha256));
                if index == self.selected {
                    rows.push(format!(
                        "  {} · expires {}",
                        w.reason,
                        display_date(w.expires_ms)
                    ));
                    if let Some(e) = &row.error {
                        rows.push(e.clone());
                    }
                }
            }
        }
        rows
    }

    fn start(&mut self, q: Option<DigestQuery>) {
        self.previous.clear();
        self.query = q;
        self.watch = None;
        self.page = None;
        self.input = Input::None;
        self.message.clear();
        self.entry.clear();
    }

    fn submit(&mut self, socket: &Path) -> Result<bool, String> {
        self.message.clear();
        match self.input {
            Input::Hash => {
                self.start(Some(indicators::search(
                    indicators::digest(&self.entry)?,
                    indicators::now()?,
                )));
                return Ok(true);
            }
            Input::Source | Input::Reason if self.entry.trim().is_empty() => {
                return Err("Enter a non-empty value.".into());
            }
            Input::Source => {
                self.source = std::mem::take(&mut self.entry);
                self.input = Input::Reason;
            }
            Input::Reason => {
                self.reason = std::mem::take(&mut self.entry);
                self.input = Input::Hours;
            }
            Input::Hours => {
                let hash = &self.query.as_ref().ok_or("No digest selected.")?.sha256;
                let w = Watch::new(
                    hash,
                    &self.source,
                    &self.reason,
                    self.entry.parse().unwrap_or(0),
                    indicators::now()?,
                )?;
                indicators::update(socket, &w, false)?;
                self.start(None);
                self.selected = 0;
                self.message = "Watch saved. Existing matches are marked separately.".into();
                return Ok(true);
            }
            _ => {}
        }
        Ok(false)
    }

    fn key(&mut self, k: KeyCode, socket: &Path) -> Result<bool, String> {
        if !matches!(self.input, Input::None) {
            match k {
                KeyCode::Esc => {
                    self.input = Input::None;
                    self.entry.clear();
                    self.message.clear();
                }
                KeyCode::Char('y') if matches!(self.input, Input::Remove) => {
                    if let Some(row) = self.rows.get(self.selected) {
                        indicators::update(socket, &row.watch, true)?;
                    }
                    self.start(None);
                    self.message = "Watch removed.".into();
                    return Ok(true);
                }
                _ if matches!(self.input, Input::Remove) => {}
                KeyCode::Char(ch) if printable(ch) => {
                    let max = match self.input {
                        // Keep the whole paste for validation, never hunt a valid prefix.
                        Input::Hash => 512,
                        Input::Source => 120,
                        Input::Reason => 500,
                        Input::Hours if ch.is_ascii_digit() => 4,
                        _ => 0,
                    };
                    if self.entry.len() + ch.len_utf8() <= max {
                        self.entry.push(ch);
                    } else {
                        self.message = "Invalid character or input too long.".into();
                    }
                }
                KeyCode::Backspace => {
                    self.entry.pop();
                    self.message.clear();
                }
                KeyCode::Enter => return self.submit(socket),
                _ => {}
            }
            return Ok(false);
        }
        self.message.clear();
        match k {
            KeyCode::Esc => {
                if self.query.is_none() {
                    *self = Self::default();
                } else {
                    self.start(None);
                }
                return Ok(true);
            }
            KeyCode::Char('/') => {
                self.input = Input::Hash;
                self.entry.clear();
            }
            KeyCode::Char('+') if self.page.is_some() => {
                self.input = Input::Source;
                self.entry.clear();
            }
            KeyCode::Char('d') if self.query.is_none() && !self.rows.is_empty() => {
                self.input = Input::Remove
            }
            KeyCode::Down if self.query.is_none() => {
                self.selected = (self.selected + 1).min(self.rows.len().saturating_sub(1))
            }
            KeyCode::Up if self.query.is_none() => self.selected = self.selected.saturating_sub(1),
            KeyCode::Enter if self.query.is_none() => {
                if let Some(row) = self.rows.get(self.selected) {
                    let watch = row.watch.clone();
                    self.start(Some(watch.query(indicators::now()?)));
                    self.watch = Some(watch);
                    return Ok(true);
                }
            }
            KeyCode::Char('r') => {
                let at = indicators::now()?;
                let watch = self.watch.take();
                let refresh = self.query.as_ref().map(|q| {
                    watch
                        .as_ref()
                        .map_or_else(|| indicators::search(q.sha256.clone(), at), |w| w.query(at))
                });
                self.start(refresh);
                self.watch = watch;
                return Ok(true);
            }
            KeyCode::Char('n') => {
                if let (Some(q), Some(next)) = (
                    &mut self.query,
                    self.page.as_ref().and_then(|p| p.next.clone()),
                ) {
                    self.previous.push(q.before.replace(next));
                    self.page = None;
                    return Ok(true);
                }
            }
            KeyCode::Char('p') => {
                if let (Some(q), Some(prev)) = (&mut self.query, self.previous.pop()) {
                    q.before = prev;
                    self.page = None;
                    return Ok(true);
                }
            }
            _ => {}
        }
        Ok(false)
    }
}

pub(super) fn key(app: &mut App, event: KeyEvent) -> bool {
    if event.kind == KeyEventKind::Repeat
        && !matches!(event.code, KeyCode::Up | KeyCode::Down | KeyCode::Backspace)
    {
        return false;
    }
    if matches!(app.hunt.input, Input::None) {
        match event.code {
            KeyCode::Char('q') => return true,
            KeyCode::PageDown => {
                app.scroll = app.scroll.saturating_add(8).min(app.scroll_limit);
                return false;
            }
            KeyCode::PageUp => {
                app.scroll = app.scroll.saturating_sub(8);
                return false;
            }
            KeyCode::Down if app.hunt.query.is_some() => {
                app.scroll = app.scroll.saturating_add(1).min(app.scroll_limit);
                return false;
            }
            KeyCode::Up if app.hunt.query.is_some() => {
                app.scroll = app.scroll.saturating_sub(1);
                return false;
            }
            _ => {}
        }
    }
    match app.hunt.key(event.code, &app.follow_up.socket) {
        Ok(true) => app.changed(),
        Ok(false) => {
            if matches!(event.code, KeyCode::Up | KeyCode::Down) {
                app.scroll = ((app.hunt.selected.saturating_sub(1)) * 2) as u16;
            } else {
                app.scroll = 0;
            }
        }
        Err(e) => {
            app.hunt.message = e;
            app.scroll = 0;
        }
    }
    false
}
