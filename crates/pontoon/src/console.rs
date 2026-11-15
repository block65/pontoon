//! `pontoon console`: an interactive session on a VM's serial console, as `docker attach`.
//!
//! What is typed goes to the guest; what the guest prints comes back through
//! [`ConsoleFilter`]. Ctrl-] detaches. On a terminal, stdin is put in raw mode
//! for the session and restored however it ends: normally, on an error, on
//! SIGINT, SIGTERM or SIGHUP, or on a panic (release builds abort, so no
//! destructor runs then). Piped input passes through as it is; once it ends,
//! pontoon relays the guest's output until the guest has been quiet for
//! [`LINGER`], as `socat -t` does.
//!
//! When stdout is a terminal too, the session runs on its alternate screen
//! ([`AltScreen`]), as tmux and full-screen editors do: on detach the modes
//! the guest set are reset and the screen from before comes back. Each
//! attach makes the guest redraw ([`Resizer`]).
//!
//! One `poll` loop serves the socket, stdin and signals, with one buffer. The
//! only other thread tells the guest the terminal's size ([`Resizer`]).

use std::ffi::OsString;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Once, OnceLock, mpsc};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

use crate::agent_client::Discard;
use crate::guest::{Command, Guest, Timeouts};
use crate::project::Project;
use crate::term::ConsoleFilter;
use crate::yaml::repr_str;

const USAGE: &str = "\
usage: pontoon console [VM]

Attach to a VM's serial console: with no VM, the one named `default`, or the
project's only VM.
Everything typed goes to the guest; Ctrl-] detaches. Input from a pipe is sent as it is, and pontoon exits once the
guest has been quiet for a second after the input ends.

options:
  -h, --help  show this help
";

/// The VM `pontoon console` attaches to when none is named.
pub const DEFAULT_VM: &str = "default";

/// Ctrl-], the byte that ends the session instead of reaching the guest.
pub const DETACH: u8 = 0x1d;

/// How long the guest may stay quiet after piped input ends before pontoon exits.
pub const LINGER: Duration = Duration::from_secs(1);

/// Signals that end the session; SIGWINCH also reaches the loop, to resize.
const SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGWINCH];

/// How long the guest's `stty` may run.
const RESIZE_TIMEOUT: Duration = Duration::from_secs(5);

/// What the `console` command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// Attach to this VM, or to the default one when none is named.
    Attach(Option<String>),
    /// Show the usage.
    Help,
}

/// Parse the words after `console`.
///
/// # Errors
/// What is wrong with the command line.
pub fn parse(rest: &[OsString]) -> Result<Parsed, String> {
    use lexopt::prelude::*;
    let mut parser = lexopt::Parser::from_args(rest.iter().cloned());
    let failed = |error: lexopt::Error| error.to_string();
    let mut vm = None;
    while let Some(arg) = parser.next().map_err(failed)? {
        match arg {
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Value(name) if vm.is_none() => vm = Some(name.string().map_err(failed)?),
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Ok(Parsed::Attach(vm))
}

/// The VM to attach to when none is named: the one called `default`, else the
/// project's only VM.
///
/// # Errors
/// More than one VM and none called `default`.
fn default_vm(names: &[&str]) -> Result<String> {
    match names {
        _ if names.contains(&DEFAULT_VM) => Ok(DEFAULT_VM.to_owned()),
        [only] => Ok((*only).to_owned()),
        _ => anyhow::bail!(
            "cannot pick a VM: none is called {DEFAULT_VM} and the project has {}; name one: pontoon console VM",
            names.join(", ")
        ),
    }
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// The user typed Ctrl-].
    Detached,
    /// Input ended, then the guest went quiet.
    Quiet,
    /// QEMU closed the console: the VM stopped.
    Closed,
    /// This signal arrived.
    Signal(libc::c_int),
}

/// Run `pontoon console` with the words after `console`, loading the project with `load`.
#[must_use]
pub fn main(rest: &[OsString], load: impl FnOnce() -> Result<Project>) -> ExitCode {
    let vm = match parse(rest) {
        Ok(Parsed::Attach(vm)) => vm,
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
    let result = load().and_then(|project| {
        project.check_claim()?;
        let vm = match vm {
            Some(vm) => vm,
            None => default_vm(&project.compose.service_names().collect::<Vec<_>>())?,
        };
        attach(&Guest::of(&project, &vm)?)
    });
    match result {
        Ok(Ended::Signal(signal)) => ExitCode::from(128 + u8::try_from(signal).unwrap_or(0)),
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            for line in format!("{error:#}").lines() {
                eprintln!("error: {line}");
            }
            ExitCode::FAILURE
        }
    }
}

fn connect(guest: &Guest) -> Result<UnixStream> {
    let path = guest.console_sock();
    match UnixStream::connect(&path) {
        Ok(stream) => Ok(stream),
        // No socket, or one no QEMU listens on any more.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            bail!("VM {} is not running", repr_str(&guest.name))
        }
        Err(error) => Err(error).with_context(|| format!("cannot connect to {}", path.display())),
    }
}

/// The tmux session `pontoon console` runs in on the host, with its status bar
/// hidden and its prefix off while attached, so a tmux in the guest has the
/// whole screen and every key. Dropping it puts both back as they were.
struct HostTmux {
    session: String,
    /// Each option's session-level value before, `None` when it was inherited.
    saved: Vec<(&'static str, Option<String>)>,
}

impl HostTmux {
    const OPTIONS: [(&'static str, &'static str); 2] = [("status", "off"), ("prefix", "None")];

    /// Hand the host tmux over; `None` outside tmux or when tmux will not answer.
    fn hand_over() -> Option<Self> {
        std::env::var_os("TMUX")?;
        let session = tmux(&["display-message", "-p", "#{session_id}"])?;
        let mut saved = Vec::new();
        for (name, value) in Self::OPTIONS {
            let before = tmux(&["show-options", "-qv", "-t", &session, name])?;
            saved.push((name, Some(before).filter(|value| !value.is_empty())));
            tmux(&["set-option", "-t", &session, name, value])?;
        }
        Some(Self { session, saved })
    }
}

impl Drop for HostTmux {
    fn drop(&mut self) {
        for (name, before) in &self.saved {
            let _ = match before {
                Some(value) => tmux(&["set-option", "-t", &self.session, name, value]),
                None => tmux(&["set-option", "-u", "-t", &self.session, name]),
            };
        }
    }
}

/// Run the host's tmux with `args`; its trimmed output, or `None` if it failed.
fn tmux(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("tmux")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn attach(guest: &Guest) -> Result<Ended> {
    let console = connect(guest)?;
    let signals = SignalPipe::install().context("cannot handle signals")?;
    // SAFETY: isatty only inspects the descriptor.
    let interactive = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    // Set when the session ran on the alternate screen, which puts the cursor back where it was.
    let mut restored = false;
    let ended = if interactive {
        eprintln!("Connected to {}. Ctrl-] to detach.", repr_str(&guest.name));
        let host_tmux = HostTmux::hand_over();
        let raw =
            RawMode::enter(libc::STDIN_FILENO).context("cannot put the terminal in raw mode")?;
        let screen = AltScreen::enter();
        let resizer = Resizer::start(guest);
        // Nothing is typed for the guest: a tmux there would put it in its
        // focused pane. The resize redraws a tmux; a shell shows itself on the first key.
        let ended = relay(&console, &signals, resizer.as_ref());
        restored = screen.is_some();
        drop(screen);
        drop(raw);
        drop(host_tmux);
        ended
    } else {
        relay(&console, &signals, None)
    };
    let prefix = if interactive && !restored { "\n" } else { "" };
    match ended {
        Ok(Ended::Closed) => eprintln!("{prefix}console: the VM closed its console"),
        Ok(Ended::Signal(_)) | Err(_) => {}
        Ok(Ended::Detached | Ended::Quiet) => eprintln!("{prefix}console: detached"),
    }
    ended
}

/// Copy between the console and stdin/stdout until one side ends.
fn relay(console: &UnixStream, signals: &SignalPipe, resizer: Option<&Resizer>) -> Result<Ended> {
    let mut filter = ConsoleFilter::default();
    let mut buf = [0u8; 4096];
    let mut input_open = true;
    loop {
        let mut fds = [
            pollfd(signals.read.as_raw_fd()),
            pollfd(console.as_raw_fd()),
            // A negative descriptor is skipped.
            pollfd(if input_open { libc::STDIN_FILENO } else { -1 }),
        ];
        let timeout = if input_open {
            -1
        } else {
            libc::c_int::try_from(LINGER.as_millis()).unwrap_or(libc::c_int::MAX)
        };
        // SAFETY: fds is a live array of fds.len() pollfds.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("poll");
        }
        if ready == 0 {
            return Ok(Ended::Quiet);
        }
        if fds[0].revents != 0 {
            let mut signal = [0u8; 1];
            read_fd(signals.read.as_raw_fd(), &mut signal).context("cannot read a signal")?;
            let signal = libc::c_int::from(signal[0]);
            if signal != libc::SIGWINCH {
                return Ok(Ended::Signal(signal));
            }
            if let Some(resizer) = resizer {
                resizer.resize();
            }
            continue;
        }
        if fds[1].revents != 0 {
            let read = match (&*console).read(&mut buf) {
                Ok(0) => return Ok(Ended::Closed),
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    return Ok(Ended::Closed);
                }
                Err(error) => return Err(error).context("cannot read the console"),
            };
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(&filter.feed(&buf[..read]))
                .and_then(|()| stdout.flush())
                .context("cannot write output")?;
        }
        if fds[2].revents != 0 {
            let read = match read_fd(libc::STDIN_FILENO, &mut buf) {
                Ok(0) => {
                    input_open = false;
                    continue;
                }
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error).context("cannot read input"),
            };
            let input = &buf[..read];
            let detach = input.iter().position(|&byte| byte == DETACH);
            let send = detach.map_or(input, |at| &input[..at]);
            (&*console)
                .write_all(send)
                .context("cannot write to the console")?;
            if detach.is_some() {
                return Ok(Ended::Detached);
            }
        }
    }
}

/// Gives the guest's ttyS0 the host terminal's size, on attach and on each
/// [`Resizer::resize`], so its shell and editors wrap and redraw to fit.
///
/// On attach it first sets a size one row taller: the kernel signals SIGWINCH
/// only when the size changes, and a tmux client on ttyS0, which never saw the
/// last session end, redraws its whole screen only on SIGWINCH.
///
/// It goes through the exec agent, never the console, whose input belongs to
/// whatever runs there. The exec runs on its own thread, so a busy or absent
/// agent cannot stall the session, and a failure leaves the size as it was.
struct Resizer {
    wake: mpsc::Sender<()>,
}

impl Resizer {
    /// Start the thread and send the current size; `None` if the thread cannot start.
    fn start(guest: &Guest) -> Option<Self> {
        let (wake, woken) = mpsc::channel::<()>();
        let guest = guest.clone();
        std::thread::Builder::new()
            .name("resize".to_owned())
            .spawn(move || {
                let mut attach = true;
                while woken.recv().is_ok() {
                    // Only the latest size matters.
                    while woken.try_recv().is_ok() {}
                    let Some(size) = window_size(libc::STDIN_FILENO) else {
                        continue;
                    };
                    let Some(line) = stty_line(size, std::mem::take(&mut attach)) else {
                        continue;
                    };
                    let command = Command {
                        line: line.as_bytes(),
                        user: b"root",
                        timeout: RESIZE_TIMEOUT,
                    };
                    let _ = guest.exec(&command, &mut Discard, &Timeouts::default());
                }
            })
            .ok()?;
        let resizer = Self { wake };
        resizer.resize();
        Some(resizer)
    }

    fn resize(&self) {
        let _ = self.wake.send(());
    }
}

fn window_size(fd: RawFd) -> Option<libc::winsize> {
    // SAFETY: an all-zero winsize is valid for TIOCGWINSZ to fill.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: size is a valid winsize to write to.
    (unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut size) } == 0).then_some(size)
}

/// The guest command that gives ttyS0 `size`, or `None` for a terminal that
/// reports no size. With `nudge`, it sets one row more first, so the size
/// changes, and the guest redraws, even when it already was `size`.
fn stty_line(size: libc::winsize, nudge: bool) -> Option<String> {
    let (rows, cols) = (size.ws_row, size.ws_col);
    if rows == 0 || cols == 0 {
        return None;
    }
    let set = format!("stty -F /dev/ttyS0 rows {rows} cols {cols}");
    Some(match rows.checked_add(1) {
        Some(taller) if nudge => format!("stty -F /dev/ttyS0 rows {taller} cols {cols}; {set}"),
        _ => set,
    })
}

fn pollfd(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for writes of buf.len() bytes.
    let read = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    usize::try_from(read).map_err(|_| io::Error::last_os_error())
}

/// The write end of the signal pipe, for the handler, which may only make async-signal-safe calls.
static SIGNAL_WRITE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(signal: libc::c_int) {
    let byte = u8::try_from(signal).unwrap_or(0);
    let fd = SIGNAL_WRITE.load(Ordering::Relaxed);
    // SAFETY: write is async-signal-safe and &byte is valid for one byte. A
    // full pipe already holds a signal for the loop, so a failed write loses nothing.
    unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
}

/// SIGINT, SIGTERM and SIGHUP turned into bytes on a pipe the relay loop polls,
/// so each ends the session through the same path as Ctrl-], and the terminal is restored.
struct SignalPipe {
    read: OwnedFd,
    _write: OwnedFd,
}

impl SignalPipe {
    fn install() -> io::Result<Self> {
        let mut fds = [0; 2];
        // SAFETY: fds has room for the two descriptors pipe2 writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 just opened both descriptors, and nothing else owns them.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        SIGNAL_WRITE.store(write.as_raw_fd(), Ordering::Relaxed);
        for signal in SIGNALS {
            // SAFETY: an all-zero sigaction is valid: no flags and an empty mask.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            // SAFETY: action is initialised and on_signal only makes async-signal-safe calls.
            if unsafe { libc::sigaction(signal, &raw const action, std::ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            read,
            _write: write,
        })
    }
}

/// Installs the panic hook that restores [`SAVED_TTY`], once.
static HOOK: Once = Once::new();

/// The terminal settings to put back, for the panic hook as well as [`RawMode`].
static SAVED_TTY: OnceLock<(RawFd, libc::termios)> = OnceLock::new();

fn restore_saved_tty() {
    leave_alt_screen();
    if let Some((fd, saved)) = SAVED_TTY.get() {
        // SAFETY: saved is a termios tcgetattr filled.
        unsafe { libc::tcsetattr(*fd, libc::TCSADRAIN, saved) };
    }
}

/// Whether stdout is on the alternate screen, for the panic hook as well as [`AltScreen`].
static ALT_SCREEN: AtomicBool = AtomicBool::new(false);

/// Switches to the alternate screen, saving the cursor.
const ENTER_ALT_SCREEN: &[u8] = b"\x1b[?1049h";

/// Undoes what a guest may have set and leaves the alternate screen, restoring
/// the cursor: mouse tracking in every encoding, focus events, bracketed paste,
/// application cursor keys and keypad, modifyOtherKeys, a hidden or restyled
/// cursor, insert mode and lost autowrap, the scroll region, the G0 character
/// set and the colours.
const LEAVE_ALT_SCREEN: &[u8] =
    b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\
\x1b[?1004l\x1b[?2004l\x1b[?1l\x1b>\x1b[>4m\x1b[?25h\x1b[0 q\x1b[4l\x1b[?7h\x1b[r\x1b(B\x1b[0m\
\x1b[?1049l";

fn leave_alt_screen() {
    if ALT_SCREEN.swap(false, Ordering::Relaxed) {
        write_stdout(LEAVE_ALT_SCREEN);
    }
}

/// Write straight to stdout's descriptor, past [`io::stdout`]'s buffer and
/// lock, which a panicking thread may hold.
fn write_stdout(mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: bytes is valid for reads of bytes.len() bytes.
        let wrote = unsafe { libc::write(libc::STDOUT_FILENO, bytes.as_ptr().cast(), bytes.len()) };
        match usize::try_from(wrote) {
            Ok(wrote) if wrote > 0 => bytes = &bytes[wrote..],
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return,
        }
    }
}

/// The host terminal on its alternate screen, given back as it was when this
/// is dropped, or by the panic hook [`RawMode`] installs.
#[must_use]
struct AltScreen(());

impl AltScreen {
    /// Switch to the alternate screen; `None` when stdout is not a terminal.
    fn enter() -> Option<Self> {
        // SAFETY: isatty only inspects the descriptor.
        if unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {
            return None;
        }
        let _ = io::stdout().flush();
        ALT_SCREEN.store(true, Ordering::Relaxed);
        write_stdout(ENTER_ALT_SCREEN);
        Some(Self(()))
    }
}

impl Drop for AltScreen {
    fn drop(&mut self) {
        let _ = io::stdout().flush();
        leave_alt_screen();
    }
}

/// A terminal in raw mode, its settings restored when this is dropped.
#[must_use]
struct RawMode {
    fd: RawFd,
    saved: libc::termios,
}

impl RawMode {
    fn enter(fd: RawFd) -> io::Result<Self> {
        // SAFETY: an all-zero termios is valid for tcgetattr to fill.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: saved is a valid termios to write to.
        if unsafe { libc::tcgetattr(fd, &raw mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = SAVED_TTY.set((fd, saved));
        HOOK.call_once(|| {
            // A panic aborts in release builds, so RawMode's drop would never run.
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore_saved_tty();
                previous(info);
            }));
        });
        let mut raw = saved;
        // SAFETY: raw is a valid termios.
        unsafe { libc::cfmakeraw(&raw mut raw) };
        // SAFETY: raw is a valid termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSADRAIN, &raw const raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: saved is the termios tcgetattr filled.
        unsafe { libc::tcsetattr(self.fd, libc::TCSADRAIN, &raw const self.saved) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn console_takes_one_vm() {
        assert_eq!(
            parse(&words(&["web"])),
            Ok(Parsed::Attach(Some("web".to_owned())))
        );
        assert_eq!(parse(&words(&["-h"])), Ok(Parsed::Help));
        assert_eq!(parse(&words(&[])), Ok(Parsed::Attach(None)));
        assert!(parse(&words(&["web", "db"])).is_err());
        assert!(parse(&words(&["--bogus", "web"])).is_err());
    }

    #[test]
    fn no_vm_named_means_default_then_the_only_one() {
        assert_eq!(default_vm(&["db", "default"]).unwrap(), "default");
        assert_eq!(default_vm(&["web"]).unwrap(), "web");
        let error = default_vm(&["web", "db"]).unwrap_err().to_string();
        assert!(error.starts_with("cannot pick a VM"), "{error}");
        assert!(error.contains("web, db"), "{error}");
    }

    fn size(rows: u16, cols: u16) -> libc::winsize {
        libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }

    #[test]
    fn resize_sets_ttys0_to_the_host_size() {
        assert_eq!(
            stty_line(size(25, 123), false).as_deref(),
            Some("stty -F /dev/ttyS0 rows 25 cols 123")
        );
        assert_eq!(stty_line(size(0, 80), false), None);
        assert_eq!(stty_line(size(24, 0), true), None);
    }

    #[test]
    fn attach_changes_the_size_before_setting_it() {
        assert_eq!(
            stty_line(size(25, 123), true).as_deref(),
            Some("stty -F /dev/ttyS0 rows 26 cols 123; stty -F /dev/ttyS0 rows 25 cols 123")
        );
        assert_eq!(
            stty_line(size(u16::MAX, 80), true).as_deref(),
            Some("stty -F /dev/ttyS0 rows 65535 cols 80")
        );
    }
}
