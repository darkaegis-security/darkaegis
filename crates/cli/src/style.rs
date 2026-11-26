//! Terminal-aware ANSI styling for human-readable CLI output.

use std::env;
use std::io::{self, IsTerminal};

/// ANSI presentation selected for one output stream.
///
/// Callers still write the same text when styling is disabled because every
/// accessor returns an empty string. This keeps redirected output suitable for
/// scripts while avoiding a separate rendering implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OutputStyle {
    enabled: bool,
}

impl OutputStyle {
    /// Selects color only for an interactive stdout that permits ANSI output.
    pub(crate) fn for_stdout() -> Self {
        let no_color = env::var_os("NO_COLOR").is_some();
        let term_is_dumb = env::var_os("TERM")
            .is_some_and(|value| value.to_string_lossy().eq_ignore_ascii_case("dumb"));
        let clicolor_is_zero =
            env::var_os("CLICOLOR").is_some_and(|value| value.to_string_lossy() == "0");
        Self::from_context(
            io::stdout().is_terminal(),
            no_color,
            term_is_dumb,
            clicolor_is_zero,
        )
    }

    const fn from_context(
        terminal: bool,
        no_color: bool,
        term_is_dumb: bool,
        clicolor_is_zero: bool,
    ) -> Self {
        Self {
            enabled: terminal && !no_color && !term_is_dumb && !clicolor_is_zero,
        }
    }

    pub(crate) const fn heading(self) -> &'static str {
        self.sequence("\x1b[1;36m")
    }

    pub(crate) const fn label(self) -> &'static str {
        self.sequence("\x1b[36m")
    }

    pub(crate) const fn success(self) -> &'static str {
        self.sequence("\x1b[1;32m")
    }

    pub(crate) const fn warning(self) -> &'static str {
        self.sequence("\x1b[1;33m")
    }

    pub(crate) const fn exec_event(self) -> &'static str {
        self.sequence("\x1b[1;32m")
    }

    pub(crate) const fn exit_event(self) -> &'static str {
        self.sequence("\x1b[1;35m")
    }

    pub(crate) const fn command(self) -> &'static str {
        self.sequence("\x1b[1;34m")
    }

    pub(crate) const fn muted(self) -> &'static str {
        self.sequence("\x1b[2m")
    }

    pub(crate) const fn reset(self) -> &'static str {
        self.sequence("\x1b[0m")
    }

    const fn sequence(self, enabled: &'static str) -> &'static str {
        if self.enabled { enabled } else { "" }
    }

    #[cfg(test)]
    pub(crate) const fn plain() -> Self {
        Self { enabled: false }
    }

    #[cfg(test)]
    pub(crate) const fn ansi() -> Self {
        Self { enabled: true }
    }
}

#[cfg(test)]
mod tests {
    use super::OutputStyle;

    #[test]
    fn styling_requires_an_enabled_terminal_context() {
        assert_eq!(
            OutputStyle::from_context(true, false, false, false),
            OutputStyle::ansi()
        );
        assert_eq!(
            OutputStyle::from_context(false, false, false, false),
            OutputStyle::plain()
        );
        assert_eq!(
            OutputStyle::from_context(true, true, false, false),
            OutputStyle::plain()
        );
        assert_eq!(
            OutputStyle::from_context(true, false, true, false),
            OutputStyle::plain()
        );
        assert_eq!(
            OutputStyle::from_context(true, false, false, true),
            OutputStyle::plain()
        );
    }
}
