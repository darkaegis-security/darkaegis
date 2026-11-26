//! Minimal startup argument parsing kept independent from the daemon runtime.

use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Args {
    pub(crate) config_path: Option<PathBuf>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum StartupAction {
    Run(Args),
    Help,
    Version,
}

impl Args {
    pub(crate) fn parse(
        arguments: impl IntoIterator<Item = OsString>,
    ) -> Result<StartupAction, String> {
        let mut arguments = arguments.into_iter();
        let mut config_path = None;

        while let Some(argument) = arguments.next() {
            match argument.to_str() {
                Some("--config") => {
                    let path = arguments
                        .next()
                        .ok_or_else(|| "--config requires a path".to_owned())?;
                    if config_path.replace(PathBuf::from(path)).is_some() {
                        return Err("--config may only be specified once".to_owned());
                    }
                }
                Some("--help" | "-h") if config_path.is_none() => return Ok(StartupAction::Help),
                Some("--version" | "-V") if config_path.is_none() => {
                    return Ok(StartupAction::Version);
                }
                Some(value) => return Err(format!("unknown argument: {value}")),
                None => return Err("arguments must be valid UTF-8".to_owned()),
            }
        }

        Ok(StartupAction::Run(Self { config_path }))
    }

    pub(crate) const fn usage() -> &'static str {
        "Usage: darkaegis-agent [--config PATH]\n       darkaegis-agent --version"
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{Args, StartupAction};

    #[test]
    fn parses_explicit_config_path() {
        let result = Args::parse([
            OsString::from("--config"),
            OsString::from("/tmp/darkaegis.toml"),
        ]);

        assert_eq!(
            result,
            Ok(StartupAction::Run(Args {
                config_path: Some(PathBuf::from("/tmp/darkaegis.toml")),
            }))
        );
    }

    #[test]
    fn rejects_duplicate_config_path() {
        let result = Args::parse([
            OsString::from("--config"),
            OsString::from("/tmp/one.toml"),
            OsString::from("--config"),
            OsString::from("/tmp/two.toml"),
        ]);

        assert_eq!(
            result,
            Err("--config may only be specified once".to_owned())
        );
    }
}
