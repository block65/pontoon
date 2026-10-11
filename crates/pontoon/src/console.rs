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
//! One `poll` loop serves the socket, stdin and signals, with one buffer. The
//! only other thread tells the guest the terminal's size ([`Resizer`]).

use std::ffi::OsString;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Once, OnceLock, mpsc};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

use crate::agent_client::Discard;
use crate::guest::{Command, Guest, Timeouts};
use crate::project::Project;
use crate::term::ConsoleFilter;
use crate::yaml::repr_str;

const USAGE: &str = "\
usage: pontoon console VM

Attach to a VM's serial console. Everything typed goes to the guest; Ctrl-]
detaches. Input from a pipe is sent as it is, and pontoon exits once the
guest has been quiet for a second after the input ends.

options:
  -h, --help  show this help
";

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
    /// Attach to this VM.
    Attach(String),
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
    vm.map(Parsed::Attach)
        .ok_or_else(|| "a VM is required".to_owned())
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

fn attach(guest: &Guest) -> Result<Ended> {
    let console = connect(guest)?;
    let signals = SignalPipe::install().context("cannot handle signals")?;
    // SAFETY: isatty only inspects the descriptor.
    let interactive = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    let ended = if interactive {
        eprintln!("Connected to {}. Ctrl-] to detach.", repr_str(&guest.name));
        let raw =
            RawMode::enter(libc::STDIN_FILENO).context("cannot put the terminal in raw mode")?;
        let resizer = Resizer::start(guest);
        // A newline prompts the guest's shell or getty to show itself.
        let ended = (&console)
            .write_all(b"\n")
            .context("cannot write to the console")
            .and_then(|()| relay(&console, &signals, resizer.as_ref()));
        drop(raw);
        ended
    } else {
        relay(&console, &signals, None)
    };
    let prefix = if interactive { "\n" } else { "" };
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
                while woken.recv().is_ok() {
                    // Only the latest size matters.
                    while woken.try_recv().is_ok() {}
                    let Some(line) = window_size(libc::STDIN_FILENO).and_then(stty_line) else {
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

/// The guest command that gives ttyS0 `size`, or `None` for a terminal that reports no size.
fn stty_line(size: libc::winsize) -> Option<String> {
    (size.ws_row > 0 && size.ws_col > 0).then(|| {
        format!(
            "stty -F /dev/ttyS0 rows {} cols {}",
            size.ws_row, size.ws_col
        )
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
    if let Some((fd, saved)) = SAVED_TTY.get() {
        // SAFETY: saved is a termios tcgetattr filled.
        unsafe { libc::tcsetattr(*fd, libc::TCSADRAIN, saved) };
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
            Ok(Parsed::Attach("web".to_owned()))
        );
        assert_eq!(parse(&words(&["-h"])), Ok(Parsed::Help));
        assert!(parse(&words(&[])).is_err());
        assert!(parse(&words(&["web", "db"])).is_err());
        assert!(parse(&words(&["--bogus", "web"])).is_err());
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
            stty_line(size(25, 123)).as_deref(),
            Some("stty -F /dev/ttyS0 rows 25 cols 123")
        );
        assert_eq!(stty_line(size(0, 80)), None);
        assert_eq!(stty_line(size(24, 0)), None);
    }
}
