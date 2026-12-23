//! `pontoon exec`: run a command in a VM through its exec agent.
//!
//! The command's stdout and stderr stream to pontoon's own as they arrive:
//! raw into a pipe or file, escaped on a terminal, which guest output could
//! otherwise drive. pontoon exits with the command's status (128+N for signal
//! N), or [`FAILED_STATUS`] when it could not run the command or report its end.

use std::ffi::OsString;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result};

use crate::agent_client::{OutputSink, Stream};
use crate::guest::{Command, EXEC_TIMEOUT_S, Guest, Timeouts};
use crate::project::Project;
use crate::shell;
use crate::term::Escaper;

/// Exit status when pontoon itself fails, as ssh: a status commands rarely return.
pub const FAILED_STATUS: u8 = 255;

const USAGE: &str = "\
usage: pontoon exec [-u USER] [--timeout SECONDS] VM COMMAND [ARG...]

Run a command in a VM through its exec agent. One COMMAND word is run as a
shell command line; several are quoted apart, so each reaches the guest as written.

options:
  -u, --user USER        user to run the command as (default: pontoon)
      --timeout SECONDS  how long the command may run (default: 30)
  -h, --help             show this help
";

/// What `pontoon exec` was asked to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecArgs {
    /// The guest user.
    pub user: Vec<u8>,
    /// Seconds the command may run.
    pub timeout_s: u32,
    /// The VM.
    pub vm: String,
    /// The command and its arguments.
    pub words: Vec<OsString>,
}

/// What the `exec` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Run a command.
    Run(ExecArgs),
    /// Show the usage.
    Help,
}

/// Parse the words after `exec`. Options come before the VM; every word after it belongs to the command.
///
/// # Errors
/// What is wrong with the command line.
pub fn parse(rest: &[OsString]) -> Result<Parsed, String> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(rest.iter().cloned());
    let mut user = b"pontoon".to_vec();
    let mut timeout_s = EXEC_TIMEOUT_S;
    let failed = |error: lexopt::Error| error.to_string();
    while let Some(arg) = parser.next().map_err(failed)? {
        match arg {
            Short('u') | Long("user") => {
                user = parser.value().map_err(failed)?.as_bytes().to_vec();
            }
            Long("timeout") => {
                timeout_s = parser.value().map_err(failed)?.parse().map_err(failed)?;
            }
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Value(vm) => {
                let vm = vm.string().map_err(failed)?;
                let mut words: Vec<OsString> = parser.raw_args().map_err(failed)?.collect();
                if words.first().is_some_and(|word| word == "--") {
                    words.remove(0);
                }
                if words.is_empty() {
                    return Err("a command is required".to_owned());
                }
                return Ok(Parsed::Run(ExecArgs {
                    user,
                    timeout_s,
                    vm,
                    words,
                }));
            }
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Err("a VM and a command are required".to_owned())
}

/// The shell command line `pontoon exec` runs: one word as written, so it
/// may use shell syntax; several quoted apart.
#[must_use]
pub fn guest_command(words: &[OsString]) -> Vec<u8> {
    match words {
        [word] => word.as_bytes().to_vec(),
        _ => shell::join(words.iter().map(|word| word.as_bytes())),
    }
}

/// pontoon's stdout and stderr, each escaped when it is a terminal.
struct Terminal {
    stdout: Option<Escaper>,
    stderr: Option<Escaper>,
    /// Whether a write found nobody reading any more, as under `| head`.
    reader_gone: bool,
}

impl Terminal {
    fn new() -> Self {
        Self {
            stdout: io::stdout().is_terminal().then(Escaper::default),
            stderr: io::stderr().is_terminal().then(Escaper::default),
            reader_gone: false,
        }
    }

    fn write(&mut self, stream: Stream, data: &[u8]) -> io::Result<()> {
        let written = match stream {
            Stream::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(data).and_then(|()| out.flush())
            }
            Stream::Stderr => io::stderr().lock().write_all(data),
        };
        if let Err(error) = &written {
            self.reader_gone |= error.kind() == io::ErrorKind::BrokenPipe;
        }
        written
    }

    /// Write out what the escapers held back for a following piece.
    fn finish(&mut self) -> io::Result<()> {
        if let Some(held) = self.stdout.as_mut().map(Escaper::finish) {
            self.write(Stream::Stdout, held.as_bytes())?;
        }
        if let Some(held) = self.stderr.as_mut().map(Escaper::finish) {
            self.write(Stream::Stderr, held.as_bytes())?;
        }
        Ok(())
    }
}

impl OutputSink for Terminal {
    fn add(&mut self, stream: Stream, data: &[u8]) -> io::Result<()> {
        let escaper = match stream {
            Stream::Stdout => &mut self.stdout,
            Stream::Stderr => &mut self.stderr,
        };
        match escaper.as_mut().map(|escaper| escaper.feed(data)) {
            Some(text) => self.write(stream, text.as_bytes()),
            None => self.write(stream, data),
        }
    }
}

fn run(args: &ExecArgs, project: &Project) -> Result<i32> {
    let guest = Guest::of(project, &args.vm)?;
    let line = guest_command(&args.words);
    let command = Command {
        line: &line,
        user: &args.user,
        timeout: Duration::from_secs(u64::from(args.timeout_s)),
    };
    let mut terminal = Terminal::new();
    let status = guest.exec(&command, &mut terminal, &Timeouts::default());
    let flushed = terminal.finish();
    // Whoever reads the output stopped reading: nothing is left to tell them,
    // as `logs` and `flows` take it.
    if terminal.reader_gone {
        return Ok(0);
    }
    let status = status?;
    flushed.context("cannot write output")?;
    Ok(status)
}

/// Run `pontoon exec` with the words after `exec`, loading the project with `load`.
pub fn main(rest: &[OsString], load: impl FnOnce() -> Result<Project>) -> ExitCode {
    let args = match parse(rest) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Help) => {
            let mut stdout = io::stdout().lock();
            return match stdout.write_all(USAGE.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        Err(message) => {
            eprint!("{USAGE}");
            eprintln!("error: {message}");
            return ExitCode::from(crate::cli::USAGE_ERROR);
        }
    };
    let result = load().and_then(|project| {
        project.check_claim()?;
        run(&args, &project)
    });
    match result.and_then(|status| {
        u8::try_from(status)
            .map_err(|_| anyhow::anyhow!("exec in {}: agent reported status {status}", args.vm))
    }) {
        Ok(status) => ExitCode::from(status),
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            ExitCode::from(FAILED_STATUS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn run_args(list: &[&str]) -> ExecArgs {
        match parse(&words(list)) {
            Ok(Parsed::Run(args)) => args,
            other => panic!("{list:?} parsed as {other:?}"),
        }
    }

    #[test]
    fn exec_passes_words_after_the_vm_to_the_guest_verbatim() {
        let args = run_args(&[
            "-u",
            "root",
            "--timeout",
            "5",
            "web",
            "ls",
            "-la",
            "--user",
            "x",
        ]);
        assert_eq!(args.user, b"root");
        assert_eq!(args.timeout_s, 5);
        assert_eq!(args.vm, "web");
        assert_eq!(guest_command(&args.words), b"ls -la --user x");
    }

    #[test]
    fn exec_defaults_to_the_pontoon_user_and_30s() {
        let args = run_args(&["web", "true"]);
        assert_eq!(
            (args.user.as_slice(), args.timeout_s),
            (&b"pontoon"[..], 30)
        );
        assert_eq!(
            run_args(&["-uroot", "--timeout=7", "web", "x"]).timeout_s,
            7
        );
    }

    #[test]
    fn exec_quotes_separate_words_apart() {
        let args = run_args(&["web", "printf", "%s\n", "a b", "$HOME"]);
        assert_eq!(guest_command(&args.words), b"printf '%s\n' 'a b' '$HOME'");
    }

    #[test]
    fn exec_runs_one_word_as_a_shell_command_line() {
        assert_eq!(
            guest_command(&run_args(&["web", "ls | wc -l"]).words),
            b"ls | wc -l"
        );
    }

    #[test]
    fn exec_drops_a_double_dash_before_the_command() {
        assert_eq!(run_args(&["web", "--", "-x"]).words, words(&["-x"]));
        assert_eq!(run_args(&["--", "web", "-x"]).words, words(&["-x"]));
        assert_eq!(
            guest_command(&run_args(&["web", "a", "--", "b"]).words),
            b"a -- b"
        );
    }

    #[test]
    fn exec_requires_a_vm_and_a_command() {
        assert!(parse(&words(&["web"])).is_err());
        assert!(parse(&words(&["web", "--"])).is_err());
        assert!(parse(&words(&[])).is_err());
        assert!(parse(&words(&["--timeout", "soon", "web", "x"])).is_err());
        assert!(parse(&words(&["--bogus", "web", "x"])).is_err());
    }
}
