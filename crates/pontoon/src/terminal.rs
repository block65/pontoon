//! `pontoon shell`: a terminal of one's own in a VM, as `docker exec -it`.
//!
//! Each run opens a pseudo-terminal in the guest through its agent, on one of
//! the VM's terminal ports, running the console user's login shell or a
//! command. It has the host terminal's size and follows its resizes, and
//! pontoon exits with the shell's status (128+N for signal N), or
//! [`FAILED_STATUS`] when it could not open the terminal or lost it.
//!
//! Every byte typed goes to the guest: there is no detach key, and the
//! terminal ends when its shell exits or pontoon does. What the guest prints
//! comes back through [`ConsoleFilter`], on the host terminal's main screen,
//! so its scrollback keeps the session.

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

use crate::agent_client::{AgentExit, TerminalConnection};
use crate::agent_proto::TermRequest;
use crate::console::{RESET_MODES, RawMode, SignalPipe, pollfd, read_fd, window_size};
use crate::exec::{FAILED_STATUS, guest_command};
use crate::guest::{Guest, Timeouts};
use crate::project::Project;
use crate::term::ConsoleFilter;
use crate::yaml::Node;

const USAGE: &str = "\
usage: pontoon shell [-u USER] [-w DIR] [VM] [-- COMMAND [ARG...]]

Open a terminal in a VM: with no VM, the one named `default`, or the project's
only VM. It runs a login shell, or COMMAND, as the service's `console.user`
in its `console.workdir` (root, in its home, without them). Each run is a
terminal of its own, up to 8 in a VM at once, and ends when its shell exits:
pontoon exits with the shell's status. Everything typed goes to the guest.
It needs a terminal; `pontoon exec` runs a command without one.

options:
  -u, --user USER    user to run the shell as
  -w, --workdir DIR  guest directory to start in
  -h, --help         show this help
";

/// The size a terminal gets when the host's reports none.
const DEFAULT_SIZE: (u16, u16) = (24, 80);

/// The `TERM` a terminal gets when the host's is unset or not a plain name:
/// the one the guest's init gives its console.
const DEFAULT_TERM: &str = "xterm-256color";

/// Gives the prompt to non-login shells started in the terminal, as the
/// guest's init does for its console.
const PROMPT_ENV: &[u8] = b"ENV=/etc/profile.d/pontoon-prompt.sh";

/// Stdin is only read while less than this, already typed, waits for the
/// guest to take it, so a paste the guest is slow to read stays bounded.
const UNSENT_LIMIT: usize = 64 * 1024;

/// What `pontoon shell` was asked to open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellArgs {
    /// The guest user, when given.
    pub user: Option<Vec<u8>>,
    /// The guest directory to start in, when given.
    pub workdir: Option<Vec<u8>>,
    /// The VM, when named.
    pub vm: Option<String>,
    /// The command and its arguments; empty for a login shell.
    pub words: Vec<OsString>,
}

/// What the `shell` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Open a terminal.
    Open(ShellArgs),
    /// Show the usage.
    Help,
}

/// Parse the words after `shell`. Options and the VM come before `--`; every word after it belongs to the command.
///
/// # Errors
/// What is wrong with the command line.
pub fn parse(rest: &[OsString]) -> Result<Parsed, String> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(rest.iter().cloned());
    let failed = |error: lexopt::Error| error.to_string();
    let mut args = ShellArgs::default();
    loop {
        // Looked for before the parser takes it, which would make the
        // command's first word the VM.
        if let Some(mut raw) = parser.try_raw_args()
            && raw.peek().is_some_and(|word| word == "--")
        {
            raw.next();
            args.words = raw.collect();
            break;
        }
        let Some(arg) = parser.next().map_err(failed)? else {
            break;
        };
        match arg {
            Short('u') | Long("user") => {
                args.user = Some(parser.value().map_err(failed)?.as_bytes().to_vec());
            }
            Short('w') | Long("workdir") => {
                args.workdir = Some(parser.value().map_err(failed)?.as_bytes().to_vec());
            }
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Value(name) if args.vm.is_none() => args.vm = Some(name.string().map_err(failed)?),
            Value(word) => {
                return Err(format!(
                    "unexpected argument {:?}; a command goes after `--`",
                    word.to_string_lossy()
                ));
            }
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Ok(Parsed::Open(args))
}

/// `term` when it is a plain terminal name, safe to put in a guest's
/// environment and likely to name an entry there; else [`DEFAULT_TERM`].
#[must_use]
pub fn guest_term(term: Option<&str>) -> &str {
    let plain = |name: &&str| {
        (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    };
    term.filter(plain).unwrap_or(DEFAULT_TERM)
}

/// The terminal `args` asks for in `vm`: the user and directory given, else
/// those of the service's `console`, else root in its home.
#[must_use]
pub fn request(
    project: &Project,
    vm: &str,
    args: &ShellArgs,
    size: (u16, u16),
    term: Option<&str>,
) -> TermRequest {
    let console = project
        .compose
        .services()
        .find(|(name, _)| *name == vm)
        .and_then(|(_, svc)| svc.get("console"))
        .and_then(Node::as_map);
    let configured = |key: &str| {
        console
            .and_then(|console| console.get(key))
            .and_then(Node::as_str)
            .map(|value| value.as_bytes().to_vec())
    };
    TermRequest {
        rows: size.0,
        cols: size.1,
        user: args
            .user
            .clone()
            .or_else(|| configured("user"))
            .unwrap_or_else(|| b"root".to_vec()),
        cwd: args
            .workdir
            .clone()
            .or_else(|| configured("workdir"))
            .unwrap_or_default(),
        command: if args.words.is_empty() {
            Vec::new()
        } else {
            guest_command(&args.words)
        },
        env: vec![
            format!("TERM={}", guest_term(term)).into_bytes(),
            PROMPT_ENV.to_vec(),
        ],
    }
}

/// How a terminal's relay ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// The shell ended, as the agent reports it.
    Exited(AgentExit),
    /// This signal arrived.
    Signal(libc::c_int),
    /// The input ended: the host terminal has gone.
    InputClosed,
}

/// The rows and columns of the terminal on `fd`, when it reports any.
fn size_of(fd: BorrowedFd<'_>) -> Option<(u16, u16)> {
    let size = window_size(fd.as_raw_fd())?;
    (size.ws_row > 0 && size.ws_col > 0).then_some((size.ws_row, size.ws_col))
}

/// Copy between `input`, the terminal in the guest and `output` until the
/// guest's shell ends, `input` ends, or a byte on `signals` names a signal
/// other than SIGWINCH, which sends the guest the size of the terminal on
/// `input`. What the guest prints is filtered as the console's is.
///
/// # Errors
/// The connection fails or the guest breaks the protocol, or `input` or
/// `output` fails.
pub fn relay(
    conn: &mut TerminalConnection,
    input: BorrowedFd<'_>,
    signals: Option<BorrowedFd<'_>>,
    output: &mut dyn Write,
) -> Result<Ended> {
    let mut filter = ConsoleFilter::default();
    let mut buf = [0u8; 4096];
    loop {
        let mut fds = [
            // A negative descriptor is skipped.
            pollfd(signals.map_or(-1, |signals| signals.as_raw_fd())),
            pollfd(conn.as_fd().as_raw_fd()),
            pollfd(if conn.unsent() < UNSENT_LIMIT {
                input.as_raw_fd()
            } else {
                -1
            }),
        ];
        if conn.unsent() > 0 {
            fds[1].events |= libc::POLLOUT;
        }
        // SAFETY: fds is a live array of fds.len() pollfds.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("poll");
        }
        if fds[0].revents != 0 {
            let mut signal = [0u8; 1];
            read_fd(fds[0].fd, &mut signal).context("cannot read a signal")?;
            let signal = libc::c_int::from(signal[0]);
            if signal != libc::SIGWINCH {
                return Ok(Ended::Signal(signal));
            }
            if let Some((rows, cols)) = size_of(input) {
                conn.send_resize(rows, cols)
                    .context("cannot write to the terminal")?;
            }
            continue;
        }
        if fds[1].revents & libc::POLLOUT != 0 {
            conn.flush().context("cannot write to the terminal")?;
        }
        if fds[1].revents & !libc::POLLOUT != 0 {
            let exit = conn.receive(&mut |printed| {
                output
                    .write_all(&filter.feed(printed))
                    .and_then(|()| output.flush())
            })?;
            if let Some(exit) = exit {
                return Ok(Ended::Exited(exit));
            }
        }
        if fds[2].revents != 0 {
            match read_fd(input.as_raw_fd(), &mut buf) {
                Ok(0) => return Ok(Ended::InputClosed),
                Ok(read) => conn
                    .send_input(&buf[..read])
                    .context("cannot write to the terminal")?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // A terminal that has gone reads as an error, not as an end.
                Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                    return Ok(Ended::InputClosed);
                }
                Err(error) => return Err(error).context("cannot read input"),
            }
        }
    }
}

/// Open the terminal and relay it on this process's own, which is raw for as
/// long. Returns the status pontoon exits with.
fn attach(args: &ShellArgs, project: &Project) -> Result<i32> {
    project.check_claim()?;
    let vm = match &args.vm {
        Some(vm) => vm.clone(),
        None => crate::console::default_vm(
            &project.compose.service_names().collect::<Vec<_>>(),
            "shell",
        )?,
    };
    let guest = Guest::of(project, &vm)?;
    let stdin = io::stdin();
    let term = std::env::var("TERM").ok();
    let size = size_of(stdin.as_fd()).unwrap_or(DEFAULT_SIZE);
    let request = request(project, &vm, args, size, term.as_deref());
    let timeouts = Timeouts {
        // An agent still ending the terminal the port carried before answers late.
        hello: Duration::from_secs(5),
        ..Timeouts::default()
    };
    let mut conn = guest.open_terminal(&request, &timeouts)?;
    let signals = SignalPipe::install().context("cannot handle signals")?;
    let raw = RawMode::enter(libc::STDIN_FILENO).context("cannot put the terminal in raw mode")?;
    let ended = relay(
        &mut conn,
        stdin.as_fd(),
        Some(signals.read.as_fd()),
        &mut io::stdout().lock(),
    );
    // Closed first, so nothing more arrives to set the modes again.
    drop(conn);
    // SAFETY: isatty only inspects the descriptor.
    if unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 {
        crate::console::write_stdout(RESET_MODES);
    }
    drop(raw);
    match ended.with_context(|| format!("terminal in {vm}"))? {
        Ended::Exited(AgentExit::Failed(reason)) if reason.starts_with("unknown user") => bail!(
            "terminal in {vm}: {reason} in its image; `pontoon shell -u root {vm}` opens root's"
        ),
        Ended::Exited(AgentExit::Failed(reason)) if !reason.is_empty() => {
            bail!("terminal in {vm}: shell did not start: {reason}")
        }
        Ended::Exited(exit) => exit
            .status()
            .with_context(|| format!("terminal in {vm}: shell did not start")),
        Ended::Signal(signal) => Ok(signal.saturating_add(128)),
        Ended::InputClosed => bail!("terminal in {vm}: this terminal has gone"),
    }
}

/// Run `pontoon shell` with the words after `shell`, loading the project with `load`.
pub fn main(rest: &[OsString], load: impl FnOnce() -> Result<Project>) -> ExitCode {
    let args = match parse(rest) {
        Ok(Parsed::Open(args)) => args,
        Ok(Parsed::Help) => {
            return match io::stdout().lock().write_all(USAGE.as_bytes()) {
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
    // SAFETY: isatty only inspects the descriptor.
    let result = if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
        load().and_then(|project| attach(&args, &project))
    } else {
        Err(anyhow::anyhow!(
            "stdin is not a terminal; `pontoon exec VM COMMAND` runs a command without one"
        ))
    };
    match result.and_then(|status| {
        u8::try_from(status).map_err(|_| anyhow::anyhow!("agent reported status {status}"))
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

    fn open_args(list: &[&str]) -> ShellArgs {
        match parse(&words(list)) {
            Ok(Parsed::Open(args)) => args,
            other => panic!("{list:?} parsed as {other:?}"),
        }
    }

    #[test]
    fn shell_takes_options_a_vm_and_a_command_after_a_double_dash() {
        assert_eq!(open_args(&[]), ShellArgs::default());
        let args = open_args(&[
            "-u",
            "root",
            "--workdir=/srv",
            "web",
            "--",
            "ls",
            "-u",
            "a b",
        ]);
        assert_eq!(args.user.as_deref(), Some(&b"root"[..]));
        assert_eq!(args.workdir.as_deref(), Some(&b"/srv"[..]));
        assert_eq!(args.vm.as_deref(), Some("web"));
        assert_eq!(guest_command(&args.words), b"ls -u 'a b'");
        assert_eq!(parse(&words(&["web", "-h"])), Ok(Parsed::Help));
    }

    #[test]
    fn a_command_with_no_vm_named_is_not_taken_for_the_vm() {
        let args = open_args(&["--", "top"]);
        assert_eq!(args.vm, None);
        assert_eq!(args.words, words(&["top"]));
        assert_eq!(open_args(&["web", "--"]).words, words(&[]));
        // After the `--`, another one and options are the command's.
        assert_eq!(
            open_args(&["--", "sh", "--", "-h"]).words,
            words(&["sh", "--", "-h"])
        );
    }

    #[test]
    fn a_command_without_the_double_dash_is_refused() {
        let error = parse(&words(&["web", "ls"])).unwrap_err();
        assert!(error.contains("a command goes after `--`"), "{error}");
        assert!(parse(&words(&["--bogus"])).is_err());
        assert!(parse(&words(&["-u"])).is_err());
    }

    #[test]
    fn only_a_plain_host_term_reaches_the_guest() {
        assert_eq!(guest_term(Some("tmux-256color")), "tmux-256color");
        assert_eq!(guest_term(Some("xterm+direct.v2")), "xterm+direct.v2");
        assert_eq!(guest_term(None), "xterm-256color");
        assert_eq!(guest_term(Some("")), "xterm-256color");
        assert_eq!(guest_term(Some("x;reboot")), "xterm-256color");
        assert_eq!(guest_term(Some("x\ny")), "xterm-256color");
        assert_eq!(guest_term(Some(&"x".repeat(65))), "xterm-256color");
    }
}
