//! The commands that launch, read, stop and build VMs: their arguments, and which output each line goes to.
//!
//! Reports (`ps`, `logs`, `doctor`) are data and go to stdout; what `up`,
//! `start`, `restart`, `stop`, `kill`, `rm`, `down` and the builds say they did
//! is status and goes to stderr.

use std::ffi::OsString;
use std::fmt;
use std::io::Write as _;

use anyhow::Result;

use crate::environ::Environ;
use crate::paths::{owner_uid, sudo_ids};
use crate::project::Project;

/// The commands this module runs.
pub const COMMANDS: [&str; 12] = [
    "up",
    "start",
    "restart",
    "ps",
    "logs",
    "doctor",
    "stop",
    "kill",
    "rm",
    "down",
    "build",
    "build-kernel",
];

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
    signal: Option<String>,
    stop: bool,
    down: crate::lifecycle::DownOptions,
    no_cache: bool,
    refresh: bool,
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
            ("kill", Short('s') | Long("signal")) => {
                options.signal = Some(parser.value()?.string()?);
            }
            ("rm", Short('s') | Long("stop")) => options.stop = true,
            ("down", Long("purge")) => options.down.purge = true,
            ("down" | "stop", Long("force")) => options.down.force = true,
            ("build-kernel", Long("no-cache")) => options.no_cache = true,
            ("build", Long("refresh")) => options.refresh = true,
            ("doctor" | "build-kernel", Value(value)) => {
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
    if !matches!(command, "doctor" | "build" | "build-kernel") {
        project.check_claim()?;
    }
    let uid = owner_uid(env);
    let caller = crate::launch::Caller {
        owner: sudo_ids(env),
        uid,
    };
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    if let Some(line) = mapping_line(project, env) {
        match command {
            "up" | "start" | "restart" => writeln!(stderr, "{line}")?,
            "ps" => writeln!(stdout, "{line}")?,
            _ => {}
        }
    }
    if matches!(command, "up" | "start" | "restart") {
        crate::launch::ensure_built(project, &options.vms, command, env, &mut stderr)?;
    }
    let result = match command {
        "up" => crate::launch::up(project, &options.vms, &caller, &mut stderr),
        "start" => crate::launch::start(project, &options.vms, &caller, &mut stderr),
        "restart" => crate::launch::restart(project, &options.vms, &caller, &mut stderr),
        "ps" => crate::ps::ps(project, &options.vms, uid, &mut stdout),
        "logs" => crate::logs::logs(
            project,
            &options.vms,
            options.lines.unwrap_or(50),
            &mut stdout,
            &mut stderr,
        ),
        "doctor" => crate::doctor::doctor(project, &mut stdout),
        "stop" => crate::lifecycle::stop(project, &options.vms, options.down.force, &mut stderr),
        "kill" => crate::lifecycle::kill(
            project,
            &options.vms,
            options.signal.as_deref().unwrap_or("KILL"),
            &mut stderr,
        ),
        "rm" => crate::lifecycle::rm(project, &options.vms, options.stop, &mut stderr),
        "down" => crate::lifecycle::down(project, &options.vms, &options.down, uid, &mut stderr),
        "build" => crate::initrd::build(
            &project.compose,
            &options.vms,
            env,
            options.refresh,
            &mut stderr,
        ),
        "build-kernel" => {
            crate::kernel::build_kernel(&project.compose, env, options.no_cache, &mut stderr)
        }
        other => Err(UsageError(format!("unknown command {other:?}")).into()),
    };
    // Whoever reads the output stopped reading: nothing is left to tell them.
    match result {
        Err(error) if crate::logs::is_broken_pipe(&error) => Ok(()),
        other => other,
    }
}

/// For a global project, which configuration it comes from:
/// `config: ~/.config/pontoon/config.yml → rust-agent (mapped from ~/src/app)`,
/// with the owner's home written as `~`. A pontoon.yml project has none.
fn mapping_line(project: &Project, env: &Environ) -> Option<String> {
    let global = project.compose.global.as_ref()?;
    let home = crate::paths::owner_home(env);
    let show = |path: &std::path::Path| crate::paths::tilde(path, home.as_deref());
    let config = show(&project.compose.path);
    Some(if global.mapped {
        format!(
            "config: {config} → {} (mapped from {})",
            global.project,
            show(&global.directory)
        )
    } else {
        format!("config: {config} → {}", global.project)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(command: &str, words: &[&str]) -> Result<Options, UsageError> {
        parse(command, words.iter().map(OsString::from).collect())
    }

    #[test]
    fn options_and_vms_may_come_in_any_order() {
        let options = parsed("down", &["a", "--purge", "b"]).unwrap();
        assert_eq!(options.vms, ["a", "b"]);
        assert!(options.down.purge);
        assert_eq!(parsed("logs", &["--lines=5", "a"]).unwrap().lines, Some(5));
        assert_eq!(parsed("logs", &["--lines", "-3"]).unwrap().lines, Some(0));
        assert_eq!(
            parsed("kill", &["-s", "TERM"]).unwrap().signal.as_deref(),
            Some("TERM")
        );
        assert!(parsed("rm", &["-s", "a"]).unwrap().stop);
    }

    #[test]
    fn options_of_other_commands_are_refused() {
        assert!(parsed("ps", &["--purge"]).is_err());
        assert!(parsed("stop", &["-s"]).is_err());
        assert!(parsed("doctor", &["vm"]).is_err());
        assert!(parsed("logs", &["--lines", "x"]).is_err());
    }
}
