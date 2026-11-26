//! Scoped terminal modes, signal shutdown and guarded viewport allocation.

use std::io::{self, IsTerminal, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crossterm::{
    cursor::{Hide, Show},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, TerminalOptions, Viewport, backend::CrosstermBackend, layout::Rect};
use signal_hook::{
    SigId,
    consts::{SIGHUP, SIGINT, SIGTERM},
};

pub(super) type Screen = Terminal<CrosstermBackend<ConsoleOutput>>;

/// Ratatui's cursor-restoration Drop logs to stderr with a panicking print.
/// Once a terminal is gone, discard only failed output to that dead terminal;
/// live-terminal errors still propagate. The main loop observes the hangup and
/// the mode guard still attempts restoration independently.
pub(super) struct ConsoleOutput(io::Stdout);

impl Write for ConsoleOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write(bytes).or_else(|error| {
            if connected().is_ok_and(|live| !live) {
                Ok(bytes.len())
            } else {
                Err(error)
            }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush().or_else(|error| {
            if connected().is_ok_and(|live| !live) {
                Ok(())
            } else {
                Err(error)
            }
        })
    }
}
pub(super) const MAX_VIEWPORT_CELLS: u32 = 262_144;
pub(super) const MAX_ALERT_ROWS: u16 = 512;

pub(super) fn area(width: u16, height: u16) -> Result<Rect, String> {
    let width = width.max(1);
    let height = height.max(1);
    if u32::from(width) * u32::from(height) > MAX_VIEWPORT_CELLS {
        return Err(format!(
            "console terminal is too large ({width}x{height}); maximum viewport is {MAX_VIEWPORT_CELLS} cells"
        ));
    }
    Ok(Rect::new(0, 0, width, height))
}

pub(super) fn require_terminal() -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("console requires interactive stdin and stdout; use status/alerts/tree --json for automation".to_owned());
    }
    if std::env::var_os("TERM")
        .is_none_or(|term| term.to_string_lossy().eq_ignore_ascii_case("dumb"))
    {
        return Err(
            "console requires a supported TERM; conventional dactl commands remain available"
                .to_owned(),
        );
    }
    Ok(())
}

/// A PTY hangup can leave valid open descriptors whose reads return EOF/EIO.
/// Check them independently of the terminal library's blocking input reader.
pub(super) fn connected() -> Result<bool, String> {
    use rustix::event::{PollFd, PollFlags, poll};
    let input = io::stdin();
    let output = io::stdout();
    let mut fds = [
        PollFd::new(&input, PollFlags::empty()),
        PollFd::new(&output, PollFlags::empty()),
    ];
    match poll(&mut fds, 0) {
        Ok(_) => Ok(!fds.iter().any(|fd| {
            fd.revents()
                .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        })),
        Err(rustix::io::Errno::INTR) => Ok(true),
        Err(error) => Err(format!("cannot check console terminal: {error}")),
    }
}

fn restore() -> io::Result<()> {
    // Attempt both even if the output terminal has closed.
    let output = execute!(io::stdout(), Show, LeaveAlternateScreen);
    let raw = disable_raw_mode();
    output.and(raw)
}

type PanicHook = dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync + 'static;

pub(super) struct Guard {
    active: Arc<AtomicBool>,
    previous_hook: Arc<PanicHook>,
    signals: Vec<SigId>,
    pub stop: Arc<AtomicBool>,
}

impl Guard {
    pub fn enter() -> Result<(Self, Screen), String> {
        require_terminal()?;
        let previous_hook: Arc<PanicHook> = Arc::from(std::panic::take_hook());
        let active = Arc::new(AtomicBool::new(false));
        let for_hook = Arc::clone(&active);
        let old_hook = Arc::clone(&previous_hook);
        std::panic::set_hook(Box::new(move |info| {
            if for_hook.swap(false, Ordering::AcqRel) && restore().is_err() {
                for_hook.store(true, Ordering::Release);
            }
            old_hook(info);
        }));
        let mut guard = Self {
            active,
            previous_hook,
            signals: Vec::new(),
            stop: Arc::new(AtomicBool::new(false)),
        };
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            let id = signal_hook::flag::register(signal, Arc::clone(&guard.stop))
                .map_err(|error| format!("cannot register console shutdown: {error}"))?;
            guard.signals.push(id);
        }
        let (width, height) = crossterm::terminal::size()
            .map_err(|error| format!("cannot query console dimensions: {error}"))?;
        let viewport = area(width, height)?;
        enable_raw_mode().map_err(|error| format!("cannot enter console raw mode: {error}"))?;
        guard.active.store(true, Ordering::Release);
        execute!(io::stdout(), EnterAlternateScreen, Hide)
            .map_err(|error| format!("cannot enter console screen: {error}"))?;
        let screen = Terminal::with_options(
            CrosstermBackend::new(ConsoleOutput(io::stdout())),
            TerminalOptions {
                viewport: Viewport::Fixed(viewport),
            },
        )
        .map_err(|error| format!("cannot initialize console renderer: {error}"))?;
        Ok((guard, screen))
    }

    pub fn finish(&mut self) -> Result<(), String> {
        let result = if self.active.swap(false, Ordering::AcqRel) {
            restore()
        } else {
            Ok(())
        };
        result.map_err(|error| {
            self.active.store(true, Ordering::Release);
            format!("cannot restore console terminal: {error}")
        })
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.finish();
        for id in self.signals.drain(..) {
            signal_hook::low_level::unregister(id);
        }
        if !std::thread::panicking() {
            let previous = Arc::clone(&self.previous_hook);
            std::panic::set_hook(Box::new(move |info| previous(info)));
        }
    }
}
