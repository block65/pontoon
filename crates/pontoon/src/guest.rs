//! Running a command in one VM through its exec agent.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::agent_client::{AgentConnection, AgentExit, OutputSink};
use crate::agent_proto::ExecRequest;
use crate::project::Project;
use crate::yaml::repr_str;

/// Seconds a command may run when the caller gives no timeout.
pub const EXEC_TIMEOUT_S: u32 = 30;
/// Exec output a caller that keeps it (rather than streams it) holds: the
/// start and end, with the middle dropped and counted, so a command writing
/// for its whole timeout cannot fill a small host's memory.
pub const EXEC_OUTPUT_HEAD_BYTES: usize = 16 * 1024;
/// See [`EXEC_OUTPUT_HEAD_BYTES`].
pub const EXEC_OUTPUT_TAIL_BYTES: usize = 48 * 1024;
/// Variables set for every command, so tools such as psql never wait on a pager.
const EXEC_ENV: [&[u8]; 2] = [b"PAGER=cat", b"TERM=dumb"];

/// How long each step of an exec may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Waiting for another pontoon process to finish with the agent port.
    pub lock: Duration,
    /// Connecting to the agent port.
    pub connect: Duration,
    /// The agent's answer to the greeting.
    pub hello: Duration,
    /// How long past the command's own timeout the agent has to report it.
    pub report_grace: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            lock: Duration::from_secs(5),
            connect: Duration::from_secs(5),
            hello: Duration::from_secs(2),
            report_grace: Duration::from_secs(5),
        }
    }
}

/// One VM of a project, by its runtime directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    /// The service name.
    pub name: String,
    /// The VM's runtime directory.
    pub dir: PathBuf,
}

/// A command for [`Guest::exec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command<'a> {
    /// A shell command line.
    pub line: &'a [u8],
    /// The guest user to run it as.
    pub user: &'a [u8],
    /// How long it may run before the agent kills it.
    pub timeout: Duration,
}

impl Guest {
    /// The project's VM `vm`.
    ///
    /// # Errors
    /// `vm` is not one of the project's services, or the project has no runtime directory.
    pub fn of(project: &Project, vm: &str) -> Result<Self> {
        if project.compose.service_index(vm).is_none() {
            bail!("unknown VM {}", repr_str(vm));
        }
        Ok(Self {
            name: vm.to_owned(),
            dir: project.vm_dir(vm)?,
        })
    }

    /// The guest exec agent's virtio-serial port.
    #[must_use]
    pub fn agent_sock(&self) -> PathBuf {
        self.dir.join("agent.sock")
    }

    /// The VM's serial console (ttyS0), a socket QEMU listens on.
    #[must_use]
    pub fn console_sock(&self) -> PathBuf {
        self.dir.join("console.sock")
    }

    /// The host side of the VM's 9p share, mounted at /mnt/share in the guest.
    #[must_use]
    pub fn share_dir(&self) -> PathBuf {
        self.dir.join("share")
    }

    /// Run `command` through the VM's agent, streaming its output into `out`.
    /// Returns its status: the exit code, or 128+N for signal N.
    ///
    /// # Errors
    /// The agent cannot be reached or breaks the protocol, the command times
    /// out or cannot start, or `out` refuses output. Each error names the VM.
    pub fn exec(
        &self,
        command: &Command<'_>,
        out: &mut dyn OutputSink,
        timeouts: &Timeouts,
    ) -> Result<i32> {
        self.exec_inner(command, out, timeouts)
            .with_context(|| format!("exec in {}", self.name))
    }

    fn exec_inner(
        &self,
        command: &Command<'_>,
        out: &mut dyn OutputSink,
        timeouts: &Timeouts,
    ) -> Result<i32> {
        let path = self.agent_sock();
        if !path.exists() {
            bail!(
                "{} is not started (no agent port at {})",
                self.name,
                path.display()
            );
        }
        let request = ExecRequest {
            timeout_ms: u32::try_from(command.timeout.as_millis()).unwrap_or(u32::MAX),
            user: command.user.to_vec(),
            command: command.line.to_vec(),
            env: EXEC_ENV.iter().map(|entry| entry.to_vec()).collect(),
        };
        let _lock = ChannelLock::take(&path, timeouts.lock)?;
        let mut conn = AgentConnection::connect(&path, timeouts.connect)?;
        conn.hello(timeouts.hello)?;
        let deadline = Instant::now() + command.timeout + timeouts.report_grace;
        let exit = conn.run(&request, out, deadline)?;
        if let Some(status) = exit.status() {
            return Ok(status);
        }
        match exit {
            AgentExit::Timeout => bail!(
                "command killed at its {}s timeout",
                command.timeout.as_secs()
            ),
            AgentExit::Failed(reason) if !reason.is_empty() => {
                bail!("command did not start: {reason}")
            }
            _ => bail!("command did not start"),
        }
    }
}

/// This process's claim on a VM's agent port, released when dropped.
///
/// The chardev serves one client and parks the next in its listen backlog,
/// where `connect()` succeeds and the command then waits out its whole
/// timeout. An flock beside the socket makes pontoon processes queue for the
/// port, and refuse by holder pid, instead of racing into that backlog. The
/// kernel drops it when the holder exits, however it exits.
#[derive(Debug)]
#[must_use]
pub struct ChannelLock {
    _file: File,
}

impl ChannelLock {
    /// Take the lock beside `sock`, waiting up to `timeout` for another holder.
    ///
    /// # Errors
    /// The lock file cannot be opened, or another process holds it past `timeout`.
    pub fn take(sock: &Path, timeout: Duration) -> Result<Self> {
        let mut path = sock.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o666)
            .open(&path)
        {
            // Created by another user (e.g. under sudo); a read-only fd still locks.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => File::open(&path),
            other => other,
        }
        .with_context(|| format!("cannot open {}", path.display()))?;
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: flock on a descriptor this function owns.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error).with_context(|| format!("cannot lock {}", path.display()));
            }
            if Instant::now() >= deadline {
                let mut holder = [0_u8; 32];
                let read = file.read_at(&mut holder, 0).unwrap_or(0);
                let holder = String::from_utf8_lossy(&holder[..read]).trim().to_owned();
                let who = if !holder.is_empty() && holder.bytes().all(|b| b.is_ascii_digit()) {
                    format!("pid {holder}")
                } else {
                    "another process".to_owned()
                };
                bail!(
                    "agent busy: {who} has held {} for over {}s",
                    path.display(),
                    timeout.as_secs_f64()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // Best effort: only says who holds it to a process that has to wait.
        let _ = file
            .set_len(0)
            .and_then(|()| file.write_at(format!("{}\n", std::process::id()).as_bytes(), 0));
        Ok(Self { _file: file })
    }
}
