//! The commands that read VMs' state: their arguments, and which output each line goes to.
//!
//! Reports (`ps`, `logs`, `doctor`) are data and go to stdout.

use std::ffi::OsString;
use std::fmt;

use anyhow::Result;

use crate::environ::Environ;
use crate::paths::owner_uid;
use crate::project::Project;

/// The commands this module runs.
pub const COMMANDS: [&str; 3] = ["ps", "logs", "doctor"];

/// A failure the command has already reported; the process only exits 1.
#[derive(Debug)]
pub struct Silent;

impl fmt::Display for Silent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("failed")
    }
}

impl std::error::Error for Silent {}

/// A command line pontoon cannot parse.
#[derive(Debug)]
pub struct UsageError(pub String);

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsageError {}

impl From<lexopt::Error> for UsageError {
    fn from(error: lexopt::Error) -> Self {
        Self(error.to_string())
    }
}

/// A command's options and the VMs it names.
#[derive(Debug, Default, PartialEq)]
struct Options {
    vms: Vec<String>,
    lines: Option<usize>,
}

fn parse(command: &str, args: Vec<OsString>) -> Result<Options, UsageError> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(args);
    let mut options = Options::default();
    while let Some(arg) = parser.next()? {
        match (command, arg) {
            ("logs", Long("lines")) => {
                let value: i64 = parser.value()?.parse()?;
                options.lines = Some(usize::try_from(value).unwrap_or(0));
            }
            ("doctor", Value(value)) => {
                return Err(UsageError(format!(
                    "unrecognized arguments: {}",
                    value.to_string_lossy()
                )));
            }
            (_, Value(vm)) => options.vms.push(vm.string()?),
            (_, arg) => return Err(arg.unexpected().into()),
        }
    }
    Ok(options)
}

/// Run `command` on `project`.
///
/// # Errors
/// A malformed command line ([`UsageError`]), or the command failing.
pub fn run(project: &Project, command: &str, args: Vec<OsString>, env: &Environ) -> Result<()> {
    let options = parse(command, args)?;
    if command != "doctor" {
        project.check_claim()?;
    }
    let uid = owner_uid(env);
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let result = match command {
        "ps" => crate::ps::ps(project, &options.vms, uid, &mut stdout),
        "logs" => crate::logs::logs(
            project,
            &options.vms,
            options.lines.unwrap_or(50),
            &mut stdout,
            &mut stderr,
        ),
        "doctor" => crate::doctor::doctor(project, &mut stdout),
        other => Err(UsageError(format!("unknown command {other:?}")).into()),
    };
    // Whoever reads the output stopped reading: nothing is left to tell them.
    match result {
        Err(error) if crate::logs::is_broken_pipe(&error) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(command: &str, words: &[&str]) -> Result<Options, UsageError> {
        parse(command, words.iter().map(OsString::from).collect())
    }

    #[test]
    fn options_and_vms_may_come_in_any_order() {
        assert_eq!(parsed("ps", &["a", "b"]).unwrap().vms, ["a", "b"]);
        assert_eq!(parsed("logs", &["--lines=5", "a"]).unwrap().lines, Some(5));
        assert_eq!(parsed("logs", &["--lines", "-3"]).unwrap().lines, Some(0));
    }

    #[test]
    fn options_of_other_commands_are_refused() {
        assert!(parsed("ps", &["--purge"]).is_err());
        assert!(parsed("doctor", &["vm"]).is_err());
        assert!(parsed("logs", &["--lines", "x"]).is_err());
    }
}
